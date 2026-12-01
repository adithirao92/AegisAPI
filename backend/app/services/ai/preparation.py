"""Server-side preparation of one bounded BOLA hypothesis for user review."""

from __future__ import annotations

from urllib.parse import quote, urlsplit, urlunsplit

from app.schemas.ai_execution import AuthenticationReadiness, PrepareControlledTestResponse
from app.schemas.api_specification import NormalizedEndpoint
from app.schemas.auth import RequestAuthenticationData
from app.services.ai.interfaces import AttackPlanner
from app.services.ai.models import AttackPlan, BolaPlanningConstraints
from app.services.ai.test_context import ControlledTestContext, ControlledTestContextStore
from app.services.ai.validator import AttackPlanValidator
from app.services.auth.auth_injector import AuthenticationInjector
from app.services.auth.exceptions import CredentialValidationError
from app.services.auth.manager import AuthenticationManager
from app.services.discovery.session import DiscoverySessionStore
from app.services.execution.models import ExecutionRequest


class ControlledTestPreparationError(ValueError):
    """A safe, expected failure while preparing a controlled test."""

    def __init__(self, message: str, status_code: int = 422) -> None:
        super().__init__(message)
        self.status_code = status_code


class ControlledTestPreparationService:
    """Build trusted context and one validated BOLA plan without executing it."""

    def __init__(
        self,
        discovery_sessions: DiscoverySessionStore,
        test_contexts: ControlledTestContextStore,
        planner: AttackPlanner,
        authentication_manager: AuthenticationManager,
        authentication_injector: AuthenticationInjector,
        validator: AttackPlanValidator | None = None,
    ) -> None:
        self._discovery_sessions = discovery_sessions
        self._test_contexts = test_contexts
        self._planner = planner
        self._authentication_manager = authentication_manager
        self._authentication_injector = authentication_injector
        self._validator = validator or AttackPlanValidator()

    def prepare(
        self,
        *,
        discovery_id: str,
        endpoint_id: str,
        target_id: str,
        constraints: BolaPlanningConstraints,
        auth_profile_id: str | None = None,
    ) -> PrepareControlledTestResponse:
        """Prepare a reviewable plan using exclusively server-resolved request inputs."""
        try:
            session = self._discovery_sessions.get(discovery_id)
        except KeyError as exc:
            raise ControlledTestPreparationError("Discovery session was not found or has expired.", 404) from exc

        endpoint = next((item for item in session.catalog.items if item.id == endpoint_id), None)
        if endpoint is None:
            raise ControlledTestPreparationError("Selected endpoint is not in the discovery session.")
        target = session.targets.get(target_id)
        if target is None:
            raise ControlledTestPreparationError("Selected target is not approved for this discovery session.")

        self._validate_endpoint_eligibility(endpoint, constraints)
        auth_data, readiness = self._resolve_authentication(endpoint, auth_profile_id)
        original_request = self._build_original_request(endpoint, target.base_url, constraints)

        planning = self._planner.plan(endpoint, constraints)
        if not planning.plans:
            detail = planning.errors[0] if planning.errors else "No controlled BOLA hypothesis could be generated."
            raise ControlledTestPreparationError(detail)
        plan = planning.plans[0]
        validation = self._validator.validate(plan, [endpoint], constraints=constraints)
        if not validation.is_valid or validation.plan is None:
            raise ControlledTestPreparationError("Generated plan did not satisfy controlled-test validation.")

        context_id = self._test_contexts.register(
            ControlledTestContext(
                endpoint=endpoint,
                original_request=original_request,
                auth_data=auth_data,
            ),
            validation.plan,
        )
        return PrepareControlledTestResponse(
            context_id=context_id,
            attack_plan=validation.plan,
            authentication=readiness,
        )

    def _validate_endpoint_eligibility(
        self,
        endpoint: NormalizedEndpoint,
        constraints: BolaPlanningConstraints,
    ) -> None:
        if endpoint.endpoint_type != "rest" or endpoint.method != "GET" or not endpoint.path:
            raise ControlledTestPreparationError("Controlled BOLA testing currently supports REST GET endpoints only.")
        if endpoint.request_schema:
            raise ControlledTestPreparationError("Endpoints with request bodies are not eligible for controlled BOLA testing.")
        if constraints.original_value in constraints.allowed_test_values:
            raise ControlledTestPreparationError("Candidate test values must differ from the original value.")

        path_names = {
            segment[1:-1]
            for segment in endpoint.path.split("/")
            if segment.startswith("{") and segment.endswith("}")
        }
        if constraints.parameter_location == "query" and "{" in (endpoint.path or ""):
            raise ControlledTestPreparationError(
                "Query identifier preparation requires an endpoint path without unresolved path templates."
            )
        query_names = {
            parameter.name
            for parameter in endpoint.parameters
            if parameter.location.lower() == "query"
        }
        if constraints.parameter_location == "path":
            if constraints.parameter_name not in path_names or path_names != {constraints.parameter_name}:
                raise ControlledTestPreparationError("Endpoint must have exactly one supported path identifier.")
        elif constraints.parameter_name not in query_names:
            raise ControlledTestPreparationError("Selected query identifier is not defined by the endpoint.")

        required_non_target = [
            parameter.name
            for parameter in endpoint.parameters
            if parameter.required
            and not (
                parameter.name == constraints.parameter_name
                and parameter.location.lower() == constraints.parameter_location
            )
        ]
        if required_non_target:
            raise ControlledTestPreparationError(
                "Endpoint requires additional values that are not supported by this controlled flow."
            )

    def _resolve_authentication(
        self,
        endpoint: NormalizedEndpoint,
        auth_profile_id: str | None = None,
    ) -> tuple[RequestAuthenticationData | None, AuthenticationReadiness]:
        if auth_profile_id is not None:
            resolution = self._authentication_manager.resolve_authentication(
                endpoint,
                endpoint.enrichment,
                profile_id=auth_profile_id,
            )
            if not resolution.success:
                raise ControlledTestPreparationError("Authentication is not ready for the selected endpoint.", 409)
            context = self._authentication_manager.get_authentication_context(
                endpoint,
                endpoint.enrichment,
                profile_id=auth_profile_id,
            )
            try:
                auth_data = self._authentication_injector.build_request_auth(context)
            except CredentialValidationError as exc:
                raise ControlledTestPreparationError("Authentication is not ready for the selected endpoint.", 409) from exc
            return auth_data, AuthenticationReadiness(
                required=True,
                status=resolution.status.value,
                profile_id=auth_profile_id,
            )

        required = endpoint.enrichment.auth_required
        resolution = self._authentication_manager.resolve_authentication(endpoint, endpoint.enrichment)
        if not resolution.success:
            raise ControlledTestPreparationError("Authentication is not ready for the selected endpoint.", 409)
        if not required:
            return None, AuthenticationReadiness(
                required=False,
                status=resolution.status.value,
                profile_id=resolution.profile_id,
            )
        context = self._authentication_manager.get_authentication_context(endpoint, endpoint.enrichment)
        try:
            auth_data = self._authentication_injector.build_request_auth(context)
        except ValueError as exc:
            raise ControlledTestPreparationError("Authentication is not ready for the selected endpoint.", 409) from exc
        return auth_data, AuthenticationReadiness(
            required=True,
            status=resolution.status.value,
            profile_id=resolution.profile_id,
        )

    def _build_original_request(
        self,
        endpoint: NormalizedEndpoint,
        base_url: str,
        constraints: BolaPlanningConstraints,
    ) -> ExecutionRequest:
        assert endpoint.path is not None
        path = endpoint.path
        query_params: dict[str, str] = {}
        if constraints.parameter_location == "path":
            path = path.replace(
                "{" + constraints.parameter_name + "}", quote(constraints.original_value, safe=""), 1
            )
        else:
            query_params[constraints.parameter_name] = constraints.original_value

        base = urlsplit(base_url)
        url = urlunsplit(
            (base.scheme, base.netloc, f"{base.path.rstrip('/')}{path}", "", "")
        )
        return ExecutionRequest(
            endpoint_id=endpoint.id,
            method="GET",
            url=url,
            query_params=query_params,
        )

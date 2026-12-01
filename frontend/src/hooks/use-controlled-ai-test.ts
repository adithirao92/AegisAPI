import { useState } from "react";

import {
  prepareAiTest,
  runAiTest,
  type BolaValues,
  type ControlledTestResult,
  type PreparedTest
} from "../services/api/ai-test";

export function useControlledAiTest() {
  const [preparedTest, setPreparedTest] = useState<PreparedTest | null>(null);
  const [result, setResult] = useState<ControlledTestResult | null>(null);
  const [stage, setStage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function prepare(input: {
    discoveryId: string;
    endpointId: string;
    targetId: string;
    values: BolaValues;
    authProfileId?: string;
  }) {
    setError(null);
    setResult(null);
    setStage("Preparing controlled AI test...");
    try {
      const response = await prepareAiTest({
        discovery_id: input.discoveryId,
        endpoint_id: input.endpointId,
        target_id: input.targetId,
        bola_values: input.values,
        auth_profile_id: input.authProfileId
      });
      setPreparedTest(response);
    } catch (caught) {
      setPreparedTest(null);
      setError(caught instanceof Error ? caught.message : "Unable to prepare the controlled AI test.");
    } finally {
      setStage(null);
    }
  }

  async function execute() {
    if (!preparedTest) return;
    setError(null);
    setResult(null);
    setStage("Running controlled AI test...");
    try {
      setResult(await runAiTest(preparedTest.context_id));
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "Unable to run the controlled AI test.");
    } finally {
      setPreparedTest(null);
      setStage(null);
    }
  }

  return { preparedTest, result, stage, error, prepare, execute };
}

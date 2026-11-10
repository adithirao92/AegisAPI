import { useState } from "react";

import { discoverApi, type DiscoveredEndpoint, type DiscoveryRequest, type DiscoveryTarget } from "../services/api/discovery";

const pause = (milliseconds: number) => new Promise(resolve => window.setTimeout(resolve, milliseconds));

export function useDiscovery() {
  const [endpoints, setEndpoints] = useState<DiscoveredEndpoint[]>([]);
  const [discoveryId, setDiscoveryId] = useState<string | null>(null);
  const [targets, setTargets] = useState<DiscoveryTarget[]>([]);
  const [stage, setStage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function discover(request: DiscoveryRequest) {
    setError(null);
    setEndpoints([]);
    setDiscoveryId(null);
    setTargets([]);
    setStage("Uploading...");
    await pause(180);
    setStage("Parsing API...");
    await pause(180);
    setStage("Discovering endpoints...");
    try {
      const result = await discoverApi(request);
      setEndpoints(result.items);
      setDiscoveryId(result.discovery_id);
      setTargets(result.targets);
    } catch (caughtError) {
      setError(caughtError instanceof Error ? caughtError.message : "Discovery failed. Please try again.");
    } finally {
      setStage(null);
    }
  }

  return { discover, endpoints, discoveryId, targets, stage, error };
}

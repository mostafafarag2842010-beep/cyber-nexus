import { useCallback, useEffect, useState } from "react";
import { api, errorText } from "./api";
import type { Asset, Project } from "./types";

export function useProjects() {
  const [projects, setProjects] = useState<Project[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const load = useCallback(async () => {
    try {
      const data = await api.get<{ items: Project[] }>("/projects?size=100");
      setProjects(data.items);
      setError("");
    } catch (err) {
      setError(errorText(err));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  return { projects, loading, error, reload: load };
}

export function useAssets(projectId: string) {
  const [assets, setAssets] = useState<Asset[]>([]);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    if (!projectId) {
      setAssets([]);
      return;
    }
    let alive = true;
    setLoading(true);
    api
      .get<Asset[]>(`/projects/${projectId}/assets`)
      .then((rows) => {
        if (alive) setAssets(rows);
      })
      .catch(() => {
        if (alive) setAssets([]);
      })
      .finally(() => {
        if (alive) setLoading(false);
      });
    return () => {
      alive = false;
    };
  }, [projectId]);

  return { assets, loading };
}

export function useInterval(callback: () => void, delay: number | null) {
  useEffect(() => {
    if (delay === null) return;
    const id = setInterval(callback, delay);
    return () => clearInterval(id);
  }, [callback, delay]);
}

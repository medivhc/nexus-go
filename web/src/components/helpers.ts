import { useEffect, useState } from "react";
import { Health } from "../gen/nexus/v1/common_pb.js";
import { useApi } from "../api/context.js";

export function healthTone(h: Health): "green" | "amber" | "red" | "gray" {
  switch (h) {
    case Health.OK:
      return "green";
    case Health.DEGRADED:
      return "amber";
    case Health.DOWN:
      return "red";
    default:
      return "gray";
  }
}

export function healthLabel(h: Health): string {
  switch (h) {
    case Health.OK:
      return "健康";
    case Health.DEGRADED:
      return "异常";
    case Health.DOWN:
      return "不可用";
    case Health.UNKNOWN:
      return "未知";
    default:
      return "未知";
  }
}

export function viaTone(
  via: string,
): "green" | "amber" | "red" | "blue" | "gray" {
  if (via === "direct") return "green";
  if (via === "relay") return "amber";
  if (via === "transit") return "blue";
  if (via === "blocked") return "red";
  return "gray";
}

export function viaLabel(via: string): string {
  if (via === "direct") return "直连";
  if (via === "relay") return "经中继";
  if (via === "transit") return "中转";
  if (via === "blocked") return "已阻断";
  return via || "未知";
}

/** RTT rendering rule (honesty): 0 or missing means "not measured",
 *  never "0 ms" — a local target is never probed (I3 decision (a)
 *  probes remote roster devices, so a remote 0 means the probe
 *  failed or never ran). */
export function fmtRtt(rttMs: bigint | number | null | undefined): string {
  if (rttMs === null || rttMs === undefined) return "—";
  const n = typeof rttMs === "bigint" ? Number(rttMs) : rttMs;
  if (!Number.isFinite(n) || n <= 0) return "未测得";
  return `${n} ms`;
}

export function fmtLoss(loss: number | null | undefined): string {
  if (loss === null || loss === undefined) return "—";
  return `${(loss * 100).toFixed(0)}%`;
}

/** Path.score has no documented range in the proto. The real engine
 *  returns 0-100 (observed live: 85); the mock used 0-1. Normalize both. */
export function normalizeScore(score: number): number {
  return score > 1 ? score / 100 : score;
}

export function scoreLabel(score: number): { text: string; tone: "blue" | "amber" | "red" } {
  const n = normalizeScore(score);
  if (n >= 0.8) return { text: "高", tone: "blue" };
  if (n >= 0.5) return { text: "波动", tone: "amber" };
  return { text: "低", tone: "red" };
}

/** Per-device latency via ExplainRoute (the proto has no per-device RTT
 *  field). Failures and 0 (unmeasured) both render as "未测得"/"—".
 *  The engine only resolves roster devices by their `.internal`
 *  name — a bare name is treated as a public name and never probed —
 *  so the query carries the suffix while the map stays keyed by the
 *  bare roster name. */
export function useDeviceLatencies(
  names: string[],
): Map<string, bigint | null> {
  const { api } = useApi();
  const [map, setMap] = useState<Map<string, bigint | null>>(new Map());
  const key = names.join("|");
  useEffect(() => {
    let alive = true;
    if (names.length === 0) {
      setMap(new Map());
      return;
    }
    Promise.all(
      names.map(async (name) => {
        try {
          const ex = await api.explainRoute(`${name}.internal`);
          return [name, ex.rttMs] as const;
        } catch {
          return [name, null] as const;
        }
      }),
    ).then((entries) => {
      if (alive) setMap(new Map(entries));
    });
    return () => {
      alive = false;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key]);
  return map;
}

/** Device status is colour + text. High latency (>100 ms) is its own
 *  state, matching the design screens. */
export function deviceStatus(
  online: boolean,
  rttMs: bigint | null | undefined,
): { tone: "green" | "amber" | "gray"; label: string } {
  if (!online) return { tone: "gray", label: "离线" };
  if (rttMs !== null && rttMs !== undefined && rttMs > 100n) {
    return { tone: "amber", label: "高延迟" };
  }
  return { tone: "green", label: "在线" };
}

/** Capability chips, derived per the P6 ruling (I3-TASK.md §4) — the
 *  proto caps are NOT shown as-is:
 *  - 终端：every device runs the daemon, so every device has a terminal.
 *  - 出口：only when caps["relay"] == "1".
 *  - 服务：unknown until P3 lands remote-service discovery, so the
 *    chip says so instead of pretending to know.
 *  Unknown caps keys are dropped, never shown bare ("files"). */
export function capsOf(device: { caps: Record<string, string> }): string[] {
  const chips = ["终端", "服务未知"];
  if (device.caps["relay"] === "1") chips.push("出口");
  return chips;
}

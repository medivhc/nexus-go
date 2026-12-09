import { useEffect, useState } from "react";
import type { CheckEvent } from "../gen/nexus/v1/doctor_pb.js";
import { useApi } from "../api/context.js";
import {
  Chip,
  ErrorBox,
  Modal,
  Spinner,
  StatusDot,
  errMsg,
} from "./ui.js";

function checkTone(status: string): "green" | "amber" | "red" | "gray" {
  if (status === "pass") return "green";
  if (status === "warn") return "amber";
  if (status === "fail") return "red";
  return "gray";
}

function checkLabel(status: string): string {
  if (status === "pass") return "通过";
  if (status === "warn") return "提示";
  if (status === "fail") return "失败";
  return status;
}

/** One-click health check, streamed live from DoctorService.RunChecks
 *  (server streaming — events appear as they complete, like the CLI
 *  `nexus doctor`). In mock mode the same events arrive from MockApi.
 *
 *  With peer set, runs remote diagnosis instead (P4, I4):
 *  DoctorService.RunRemoteChecks streams the peer's own checks back
 *  through the local daemon; the modal title names the peer. */
export function DoctorModal({
  title,
  peer,
  peerName,
  onClose,
}: {
  title?: string;
  peer?: string;
  peerName?: string;
  onClose: () => void;
}) {
  const { api } = useApi();
  const [events, setEvents] = useState<CheckEvent[]>([]);
  const [running, setRunning] = useState(true);
  const [error, setError] = useState<string | undefined>(undefined);
  const modalTitle = title ?? (peer ? `远程诊断 — ${peerName ?? peer}` : "一键体检");

  useEffect(() => {
    let alive = true;
    setEvents([]);
    setRunning(true);
    setError(undefined);
    const run = peer
      ? api.runRemoteChecks(peer, (event) => {
          if (alive) setEvents((prev) => [...prev, event]);
        })
      : api.runChecks(true, (event) => {
          if (alive) setEvents((prev) => [...prev, event]);
        });
    run
      .then(() => {
        if (alive) setRunning(false);
      })
      .catch((e: unknown) => {
        if (alive) {
          setError(errMsg(e));
          setRunning(false);
        }
      });
    return () => {
      alive = false;
    };
  }, [api, peer]);

  const passed = events.filter((e) => e.status === "pass").length;
  const warned = events.filter((e) => e.status === "warn").length;
  const failed = events.filter((e) => e.status === "fail").length;

  return (
    <Modal title={modalTitle} onClose={onClose}>
      <div className="mb-3 flex items-center gap-2">
        {running ? (
          <>
            <Spinner />
            <span className="text-sm text-slate-300">
              检查进行中…（已完成 {events.length} 项）
            </span>
          </>
        ) : (
          <span className="text-sm text-slate-200">
            {events.length === 0
              ? "暂无检查结果"
              : `${passed} 项通过、${warned} 项提示、${failed} 项失败`}
          </span>
        )}
      </div>
      {error && <ErrorBox message={error} />}
      <ul className="max-h-[50vh] space-y-2 overflow-y-auto pr-1">
        {events.map((e, i) => (
          <li
            key={`${e.name}-${i}`}
            className="rounded-xl border border-white/5 bg-white/[0.03] px-3 py-2"
          >
            <div className="flex items-center justify-between gap-2">
              <span className="text-sm text-slate-100">{e.name}</span>
              <StatusDot tone={checkTone(e.status)} label={checkLabel(e.status)} />
            </div>
            <p className="mt-0.5 text-xs text-slate-400">{e.detail}</p>
            {e.hint && <p className="text-xs text-amber-300/90">下一步：{e.hint}</p>}
          </li>
        ))}
      </ul>
      {!running && events.length > 0 && (
        <div className="mt-4 flex justify-end">
          <Chip tone={failed > 0 ? "red" : warned > 0 ? "amber" : "green"}>
            {failed > 0
              ? "有失败项，按提示处理后重试"
              : warned > 0
                ? "无失败，提示项可稍后处理"
                : "全部通过"}
          </Chip>
        </div>
      )}
    </Modal>
  );
}

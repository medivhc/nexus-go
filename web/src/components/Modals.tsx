import { useState } from "react";
import { Service } from "../gen/nexus/v1/common_pb.js";
import { useApi } from "../api/context.js";
import {
  Field,
  GhostButton,
  Modal,
  PrimaryButton,
  errMsg,
  inputClass,
} from "./ui.js";

/** Join a device. Calls NodeService.Join (the same RPC as `nexus join`
 *  re-join). NOTE: proto Join carries no manager address, so first-time
 *  join still needs the CLI --via path; the server's error is shown
 *  verbatim in that case. */
export function JoinDeviceModal({ onClose, onDone }: { onClose: () => void; onDone: () => void }) {
  const { api } = useApi();
  const [code, setCode] = useState("");
  const [name, setName] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const submit = async () => {
    setError("");
    setBusy(true);
    try {
      await api.join(code.trim(), name.trim());
      onDone();
      onClose();
    } catch (e) {
      setError(errMsg(e));
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal title="加入新设备" onClose={onClose}>
      <Field label="加入码（管理端签发，如 XXX-XXXXXX）">
        <input className={inputClass} value={code} onChange={(e) => setCode(e.target.value)} placeholder="输入加入码" />
      </Field>
      <Field label="设备名">
        <input className={inputClass} value={name} onChange={(e) => setName(e.target.value)} placeholder="如 nu-sh-1217" />
      </Field>
      {error && <p className="mb-3 text-sm text-red-300">{error}</p>}
      <p className="mb-4 text-xs text-slate-400">
        首次入网需指定管理端地址，控制台的 Join 只覆盖重加入；首次加入请用 CLI（`nexus join &lt;code&gt; --via &lt;addr&gt;`），服务端会如实返回原因。
      </p>
      <div className="flex justify-end gap-2">
        <GhostButton onClick={onClose}>取消</GhostButton>
        <PrimaryButton onClick={submit} disabled={busy || !code.trim() || !name.trim()}>
          {busy ? "加入中…" : "加入"}
        </PrimaryButton>
      </div>
    </Modal>
  );
}

/** Issue a join code. Calls NodeService.Invite (I3 P5 — the same store
 *  call as `nexus invite`): single-use, valid for 10 minutes, manager
 *  only. The modal shows the code, the join command for the new
 *  device, and the root fingerprint to compare after joining. */
export function InviteCodeModal({ onClose }: { onClose: () => void }) {
  const { api } = useApi();
  const [code, setCode] = useState("");
  const [via, setVia] = useState("");
  const [fingerprint, setFingerprint] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [copied, setCopied] = useState(false);

  const issue = async () => {
    setError("");
    setBusy(true);
    try {
      const res = await api.invite();
      setCode(res.code);
      setVia(res.managerAddrs[0] ?? "");
      setFingerprint(
        [...res.rootFingerprint]
          .map((b) => b.toString(16).padStart(2, "0"))
          .join(""),
      );
    } catch (e) {
      setError(errMsg(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal title="生成加入码" onClose={onClose}>
      {!code && !error && (
        <p className="mb-4 text-sm text-slate-400">
          为下一台设备签发一个加入码（一次性、10 分钟有效，仅管理端可签发，与 CLI `nexus invite` 同一接口）。
        </p>
      )}
      {error && <p className="mb-3 text-sm text-red-300">{error}</p>}
      {code && (
        <>
          <Field label="加入码（一次性，10 分钟内有效）">
            <input className={inputClass} value={code} readOnly onFocus={(e) => e.target.select()} />
          </Field>
          <Field label="在新设备上运行">
            <input
              className={inputClass}
              value={via ? `nexus join ${code} --via ${via}` : `nexus join ${code} --via <管理端地址>`}
              readOnly
              onFocus={(e) => e.target.select()}
            />
          </Field>
          <p className="mb-4 break-all font-mono text-xs text-slate-500">
            根指纹（加入后核对）：{fingerprint}
          </p>
        </>
      )}
      <div className="flex justify-end gap-2">
        <GhostButton onClick={onClose}>关闭</GhostButton>
        {code ? (
          <PrimaryButton
            onClick={async () => {
              try {
                await navigator.clipboard.writeText(code);
                setCopied(true);
              } catch {
                setCopied(false);
              }
            }}
          >
            {copied ? "已复制" : "复制加入码"}
          </PrimaryButton>
        ) : (
          <PrimaryButton onClick={issue} disabled={busy}>
            {busy ? "签发中…" : "签发加入码"}
          </PrimaryButton>
        )}
      </div>
    </Modal>
  );
}

export function PublishServiceModal({ onClose, onDone }: { onClose: () => void; onDone: () => void }) {
  const { api } = useApi();
  const [name, setName] = useState("");
  // No hardcoded default: the device must be this machine (the server
  // refuses publishing for any other device), and proto carries no
  // self marker — the user types the local device name. A wrong
  // hardcoded default (previously "xc-pc-linux") would fail on every
  // other machine.
  const [device, setDevice] = useState("");
  const [proto, setProto] = useState("http");
  const [port, setPort] = useState("8080");
  const [group, setGroup] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const submit = async () => {
    setError("");
    setBusy(true);
    try {
      const portNum = Number(port);
      if (!name.trim() || !device.trim() || !Number.isInteger(portNum) || portNum <= 0 || portNum > 65535) {
        throw new Error("服务名、所在设备与 1–65535 端口必填");
      }
      const svc = new Service({
        name: `${name.trim()}.${device.trim().toLowerCase()}.internal`,
        device: device.trim(),
        proto,
        port: portNum,
      });
      // R159: a group goes through /web/services (the frozen proto
      // Service has no group field); ungrouped keeps the RPC path.
      if (group.trim()) {
        await api.publishGroupedService(svc, group.trim().toLowerCase());
      } else {
        await api.publishService(svc);
      }
      onDone();
      onClose();
    } catch (e) {
      setError(errMsg(e));
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal title="发布服务" onClose={onClose}>
      <Field label="服务名">
        <input className={inputClass} value={name} onChange={(e) => setName(e.target.value)} placeholder="如 code-server" />
      </Field>
      <Field label="所在设备">
        <input className={inputClass} value={device} onChange={(e) => setDevice(e.target.value)} placeholder="本机设备名，如 xc-pc-linux" />
      </Field>
      <div className="flex gap-3">
        <div className="flex-1">
          <Field label="协议">
            <select className={inputClass} value={proto} onChange={(e) => setProto(e.target.value)}>
              <option value="http">HTTP</option>
              <option value="tcp">TCP</option>
              <option value="udp">UDP</option>
            </select>
          </Field>
        </div>
        <div className="flex-1">
          <Field label="端口">
            <input className={inputClass} value={port} onChange={(e) => setPort(e.target.value)} inputMode="numeric" />
          </Field>
        </div>
      </div>
      {error && <p className="mb-3 text-sm text-red-300">{error}</p>}
      <Field label="服务组（可选，R159）">
        <input
          className={inputClass}
          value={group}
          onChange={(e) => setGroup(e.target.value)}
          placeholder="如 dev-stack：同一应用的多个端口归为一组"
        />
      </Field>
      <p className="mb-4 text-xs text-slate-400">
        发布后地址为 &lt;服务&gt;.&lt;设备&gt;.internal:&lt;端口&gt;，网内任意设备均可按名字访问。
      </p>
      <div className="flex justify-end gap-2">
        <GhostButton onClick={onClose}>取消</GhostButton>
        <PrimaryButton onClick={submit} disabled={busy}>
          {busy ? "发布中…" : "发布"}
        </PrimaryButton>
      </div>
    </Modal>
  );
}

export function ConfirmModal({
  title,
  body,
  confirmLabel,
  onClose,
  onConfirm,
}: {
  title: string;
  body: string;
  confirmLabel: string;
  onClose: () => void;
  onConfirm: () => Promise<void> | void;
}) {
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  return (
    <Modal title={title} onClose={onClose}>
      <p className="mb-3 text-sm text-slate-300">{body}</p>
      {error && <p className="mb-3 text-sm text-red-300">{error}</p>}
      <div className="flex justify-end gap-2">
        <GhostButton onClick={onClose}>取消</GhostButton>
        <PrimaryButton
          disabled={busy}
          onClick={async () => {
            setBusy(true);
            try {
              await onConfirm();
              onClose();
            } catch (e) {
              setError(errMsg(e));
              setBusy(false);
            }
          }}
        >
          {busy ? "执行中…" : confirmLabel}
        </PrimaryButton>
      </div>
    </Modal>
  );
}

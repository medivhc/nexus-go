// Live check: run the real generated connect-es client (ConnectApi) against
// a running daemon's loopback control address and print what comes back.
// Usage: `npm run livecheck -- http://127.0.0.1:<control-port>`
// (base URL from argv[2] or $NEXUS_API_URL). DoctorService is expected to
// fail until the M3-complete track lands it — that failure is asserted,
// not hidden.
import { ConnectApi } from "../src/api/connect.js";

async function main(): Promise<void> {
  const baseUrl = process.argv[2] ?? process.env.NEXUS_API_URL;
  if (!baseUrl) throw new Error("usage: livecheck <baseUrl>");
  const api = new ConnectApi(baseUrl);

  const devices = await api.listDevices();
  console.log(
    "listDevices ok:",
    devices.devices.map((d) => `${d.name} online=${d.online} v${d.version}`).join(", "),
    `rosterVersion=${devices.rosterVersion}`,
  );

  const services = await api.listServices();
  console.log(
    "listServices ok:",
    services.map((s) => `${s.name}:${s.port} ${s.proto} health=${s.health}`).join("; ") || "(none)",
  );

  for (const name of ["code-server", "testbox"]) {
    try {
      const ex = await api.explainRoute(name);
      console.log(
        `explainRoute(${name}) ok: via=${ex.via} rttMs=${ex.rttMs} reason=${ex.reason}`,
      );
    } catch (e) {
      console.log(`explainRoute(${name}) failed: ${(e as Error).message}`);
    }
  }

  try {
    const r = await api.resolve("code-server.testbox.internal");
    console.log(
      `resolve(code-server) ok: service=${r.service?.name} paths=${r.paths
        .map((p) => `${p.via} rtt=${p.rttMs}ms loss=${p.loss} score=${p.score}`)
        .join("; ")}`,
    );
  } catch (e) {
    console.log(`resolve(code-server) failed: ${(e as Error).message}`);
  }

  const rules = await api.listRules();
  console.log(`listRules ok: ${rules.length} rule(s)`);

  for (const call of ["getReport", "runChecks"] as const) {
    try {
      if (call === "getReport") {
        const rep = await api.getReport();
        console.log(`getReport ok (UNEXPECTED in I2): ${rep.summary}`);
      } else {
        let n = 0;
        await api.runChecks(true, () => {
          n += 1;
        });
        console.log(`runChecks ok (UNEXPECTED in I2): ${n} events`);
      }
    } catch (e) {
      console.log(`${call} failed as expected pre-M3-complete: ${(e as Error).message}`);
    }
  }
  console.log("LIVECHECK DONE");
}

main().catch((e: unknown) => {
  console.error(e);
  process.exit(1);
});

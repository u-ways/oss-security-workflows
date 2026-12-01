const { exec, execFile } = require("child_process");
const cp = require("child_process");

function run(host) {
  // ruleid: js-child-process-exec-dynamic
  exec(`ping -c 1 ${host}`);
  // ruleid: js-child-process-exec-dynamic
  cp.execSync("nslookup " + host);
  // ok: js-child-process-exec-dynamic
  exec("uptime");
  // ok: js-child-process-exec-dynamic
  execFile("ping", ["-c", "1", host]);
}

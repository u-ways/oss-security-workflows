// Planted SAST fixture: insecure on purpose. Never run this code.
const { exec } = require("child_process");
const http = require("http");

http
  .createServer((req, res) => {
    const host = new URL(req.url, "http://localhost").searchParams.get("host");
    exec(`ping -c 1 ${host}`, (error, stdout) => {
      res.end(stdout);
    });
  })
  .listen(8080);

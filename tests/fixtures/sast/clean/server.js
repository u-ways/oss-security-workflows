// Clean SAST fixture: the safe equivalent of the planted code.
const { execFile } = require("child_process");
const http = require("http");

http
  .createServer((req, res) => {
    const host = new URL(req.url, "http://localhost").searchParams.get("host");
    execFile("ping", ["-c", "1", host], (error, stdout) => {
      res.end(stdout);
    });
  })
  .listen(8080);

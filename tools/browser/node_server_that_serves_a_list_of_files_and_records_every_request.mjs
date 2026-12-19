// Development tool (not part of the released library). The server of gate C8.4 (DECISIONS F66): it serves a LIST of files and nothing else, on 127.0.0.1 only, and records every request.
//
// Usage:  node tools/browser/node_server_that_serves_a_list_of_files_and_records_every_request.mjs --allow-list FILE --result-file FILE --request-log-file FILE [--seconds-to-live N]
//   --allow-list FILE        JSON { "files": { "<url path>": "<absolute path of the file that is served for it>", ... } } (made by the gate; a url path that is not in it does not exist)
//   --result-file FILE       the body of the first POST to /result is written here (a second POST is refused with 409)
//   --request-log-file FILE  one JSON line per request is appended here as it is answered: { method, url (at most 200 characters), status, bytes_sent }
//   --seconds-to-live N      the server ends itself after N seconds (default 900) so that a gate that dies leaves no server behind
// The server prints one line "LISTENING <port>" when it is ready (the port is chosen by the system). Answers: GET of a listed path 200 (the type is set from the ending of the path; no caching);
// GET of anything else 404; a url longer than 2000 characters 414; the one POST to /result 200 (another POST or a POST to any other path 405/409/404); every other method 405.
import { createServer } from "node:http";
import { appendFileSync, readFileSync, writeFileSync } from "node:fs";

const LONGEST_URL_THAT_IS_ANSWERED_IN_CHARACTERS = 2000;
const LARGEST_RESULT_BODY_IN_OCTETS = 64 * 1024 * 1024;
const CONTENT_TYPE_BY_ENDING = { ".mjs": "text/javascript", ".js": "text/javascript", ".json": "application/json", ".html": "text/html; charset=utf-8", ".wasm": "application/wasm", ".zkey": "application/octet-stream" };

function read_the_command_line() {
  const values = {};
  const arguments_of_the_command = process.argv.slice(2);
  for (let position = 0; position < arguments_of_the_command.length; position += 2) {
    const name = arguments_of_the_command[position];
    if (!["--allow-list", "--result-file", "--request-log-file", "--seconds-to-live"].includes(name) || arguments_of_the_command[position + 1] === undefined) { process.stderr.write(`usage: see the head of ${process.argv[1]}\n`); process.exit(2); }
    values[name] = arguments_of_the_command[position + 1];
  }
  for (const required of ["--allow-list", "--result-file", "--request-log-file"]) { if (values[required] === undefined) { process.stderr.write(`missing ${required}\n`); process.exit(2); } }
  return values;
}

const command_line = read_the_command_line();
const allow_list_document = JSON.parse(readFileSync(command_line["--allow-list"], "utf8"));
const FILE_FOR_EACH_URL_PATH = new Map(Object.entries(allow_list_document.files));
let a_result_has_been_received = false;

function record_one_request(method, url, status, bytes_sent) {
  appendFileSync(command_line["--request-log-file"], JSON.stringify({ method, url: String(url).slice(0, 200), status, bytes_sent }) + "\n");
}

function answer(response, request, status, headers, body) {
  response.writeHead(status, { "cache-control": "no-store", "x-content-type-options": "nosniff", ...headers });
  response.end(body);
  record_one_request(request.method, request.url, status, body === undefined ? 0 : Buffer.byteLength(body));
}

const server = createServer((request, response) => {
  const url_text = request.url === undefined ? "" : request.url;
  if (url_text.length > LONGEST_URL_THAT_IS_ANSWERED_IN_CHARACTERS) { answer(response, request, 414, { "content-type": "text/plain" }, "the address is too long"); return; }
  const path_without_query = url_text.split("?")[0];
  if (request.method === "POST") {
    if (path_without_query !== "/result") { answer(response, request, 404, { "content-type": "text/plain" }, "no such path"); return; }
    if (a_result_has_been_received) { answer(response, request, 409, { "content-type": "text/plain" }, "a result has been received already"); return; }
    a_result_has_been_received = true;
    const pieces = [];
    let received_octets = 0;
    request.on("data", (piece) => { received_octets += piece.length; if (received_octets <= LARGEST_RESULT_BODY_IN_OCTETS) { pieces.push(piece); } });
    request.on("end", () => {
      if (received_octets > LARGEST_RESULT_BODY_IN_OCTETS) { answer(response, request, 413, { "content-type": "text/plain" }, "the result is too large"); return; }
      writeFileSync(command_line["--result-file"], Buffer.concat(pieces));
      answer(response, request, 200, { "content-type": "text/plain" }, "received");
    });
    return;
  }
  if (request.method !== "GET") { answer(response, request, 405, { "content-type": "text/plain", allow: "GET, POST" }, "method not allowed"); return; }
  // only the exact path (a query is allowed and ignored: the page is told its mode by ?mode=...); never a path that is computed: `..`, encoded dots and the like are simply not in the list
  const file_path = FILE_FOR_EACH_URL_PATH.get(path_without_query);
  if (file_path === undefined) { answer(response, request, 404, { "content-type": "text/plain" }, "no such path"); return; }
  const ending = path_without_query.slice(path_without_query.lastIndexOf("."));
  answer(response, request, 200, { "content-type": CONTENT_TYPE_BY_ENDING[ending] || "application/octet-stream" }, readFileSync(file_path));
});

server.listen(0, "127.0.0.1", () => { process.stdout.write(`LISTENING ${server.address().port}\n`); });
setTimeout(() => { process.exit(3); }, 1000 * Number(command_line["--seconds-to-live"] || 900)).unref();
process.on("SIGTERM", () => { server.close(); process.exit(0); });

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { requests, budget } = require("../arisec/web/static/scan.js").ScanForm;

test("multiline Deskmate upload and pasted JSON have identical content", () => {
  const raw = fs.readFileSync(path.join(__dirname, "../demo/deskmate/trace.json"), "utf8");
  assert.deepEqual(requests(raw), [JSON.parse(raw)]);
  assert.deepEqual(requests("\ufeff" + raw + "\n"), [JSON.parse(raw)]);
});

test("JSONL retains individual requests and original line numbers", () => {
  assert.deepEqual(requests('\n{"a":1}\r\n\n{"b":2}'), [{a: 1}, {b: 2}]);
  assert.throws(() => requests('\n{"a":1}\n\nbroken'), /line 4/);
  for (const doc of ["", "  ", "null", "[]", "3"]) assert.throws(() => requests(doc));
});

test("agent defaults fit the server cap including replays and new wording", () => {
  const session = {controls: 2, max_runs: 480};
  const agent = {id: "agent", max_trials: 5};
  const inv = {applicable: Array(15), agent_runs: [[193, 356, 519, 682, 845], [480, 720, 900, 1200, 1400]]};
  assert.deepEqual(budget(inv, agent, 3, 0, session), {count:15, available:2, trials:2, base:34, max:356});
  assert.equal(budget(inv, agent, 2, 1, session).available, 1);
  assert.equal(budget(inv, {id:"free", single_technique:true, max_trials:3}, 3, 0, session).base, 9);
  assert.equal(budget(inv, {id:"report", max_trials:5}, 3, 0, session).base, 51);
});

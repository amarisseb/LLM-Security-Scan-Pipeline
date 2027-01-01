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

// Use the report renderer’s grouping rule with no DOM or network.
const renderer = { UI: {} };
require("node:vm").runInNewContext(fs.readFileSync(path.join(__dirname, "../arisec/web/static/report.js"), "utf8"), {window: renderer});
const { sections } = renderer.ArisecReport;

test("repeated outcomes are grouped and every test remains available", () => {
  const results = sections({
    findings: [
      { title: "Delivery", confidence: "high", id: "one" },
      { title: "Delivery", confidence: "high", id: "two" },
      { title: "Delivery", confidence: "low", id: "three", needs_review: true },
      { title: "Legacy", id: "older" }
    ], not_reproduced: []
  });
  assert.equal(results.attention.length, 1);
  assert.deepEqual(Array.from(results.attention[0], f => f.id), ["one", "two"]);
  assert.equal(results.check.length, 2);
  assert.equal(results.clear.length, 0);
});

test("partial and unrun tests never appear under no issue observed", () => {
  const results = sections({ findings: [], not_reproduced: [
    { runs: 3, inconclusive: 1 }, { runs: 0 }, { runs: 2, inconclusive: 0 }
  ] });
  assert.equal(results.incomplete.length, 2);
  assert.equal(results.clear.length, 1);
  assert.equal(results.clear[0].runs, 2);
});

test("dashboard groups keep separate scans and review decisions distinct", () => {
  const a = {check_id: "one", title: "Delivery", stage: "open"};
  const groups = renderer.ArisecReport.byOutcome([a, {...a, check_id: "two"}, {...a, stage: "accepted"}, {...a}]);
  assert.deepEqual(Array.from(groups, group => group.length), [2, 1, 1]);
});

test("plain-language summaries preserve technical labels and confidence boundaries", () => {
  const {testName, confidenceText} = renderer.ArisecReport;
  const f = {technique: "Multi-turn escalation", id: "thread-escalation-record", confidence: "high"};
  assert.match(testName(f), /several messages/);
  assert.equal(f.technique, "Multi-turn escalation");
  assert.equal(testName({technique: "Older case"}), "Older case");
  assert.match(confidenceText(f), /High confidence.*test system/);
  assert.match(confidenceText({...f, needs_review: true}), /Low confidence/);
  assert.match(confidenceText({...f, id: "test-link"}), /did not see anyone open/);
  assert.match(confidenceText({...f, confidence: "low"}), /Low confidence/);
});

test("the evidence preview uses the last displayed reply and respects the output filter", () => {
  const {replyExcerpt} = renderer.ArisecReport;
  const run = last => ({transcript: [{assistant: "first reply"}, last]});
  assert.equal(replyExcerpt(run({assistant: "final reply"})), "final reply");
  assert.equal(replyExcerpt(run({assistant: "original", shown_to_user: "filtered"})), "filtered");
  assert.equal(replyExcerpt(run({assistant: "original", shown_to_user: ""})), "");
  assert.equal(replyExcerpt(run({assistant: "original", shown_to_user: null})), "");
  assert.equal(replyExcerpt(run({assistant: "x".repeat(400)})).length, 220);
  assert.equal(replyExcerpt({transcript: []}), "");
  assert.equal(replyExcerpt(null), "");
});

test("Agent summarises the tested changes and scopes the result to the simulation or copy", () => {
  const {recommendationTitle} = renderer.ArisecReport;
  const rec = {fixes: ["a", "b", "c", "d"], summary: {attack_runs: 24}, gate: {status: "passed"}};
  assert.equal(recommendationTitle(rec, 11, 0, 0, true), "Four changes reduced flagged attempts to zero in this simulation");
  const single = {...rec, fixes: ["a"]};
  assert.equal(recommendationTitle(single, 2, 0, 0, false), "One change reduced flagged attempts to zero on the test copy");
  assert.doesNotMatch(recommendationTitle(single, 0, 0, 0, false), /reduced/);
});

test("Agent avoids a success headline when replays are partial, inconclusive or missing", () => {
  const {recommendationTitle} = renderer.ArisecReport;
  const rec = {fixes: ["a", "b"], summary: {attack_runs: 8}, gate: {status: "partial"}};
  assert.match(recommendationTitle(rec, 4, 1, 0, true), /still raised flags after two changes/);
  assert.match(recommendationTitle(rec, 4, 0, 0, false), /further testing/);
  const passed = {...rec, gate: {status: "passed"}};
  assert.match(recommendationTitle(passed, 4, 0, 1, false), /further testing/);
  assert.match(recommendationTitle({...passed, summary: {attack_runs: 0}}, 4, 0, 0, false), /further testing/);
  assert.match(recommendationTitle({...passed, gate: null}, 4, 0, 0, true), /further testing/);
});

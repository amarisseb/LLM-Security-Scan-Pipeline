/* Pure scan form rules. Shared by the browser and the offline UI tests. */
(function (root) {
  "use strict";
  function requests(raw) {
    var source = raw.replace(/^\uFEFF/, "").trim();
    if (!source) throw new Error("That file is empty. Choose a JSON request or JSONL file.");
    function documentOf(value) {
      return value && typeof value === "object" && !Array.isArray(value);
    }
    var records = [], whole;
    try { whole = JSON.parse(source); } catch (_) { /* try one object per line */ }
    if (whole !== undefined) {
      if (!documentOf(whole)) throw new Error("Choose one request object or one object per line.");
      return [whole];
    }
    raw.replace(/^\uFEFF/, "").split(/\r?\n/).forEach(function (line, i) {
      if (!line.trim()) return;
      var doc;
      try { doc = JSON.parse(line); } catch (_) { /* report the original line number */ }
      if (!documentOf(doc)) throw new Error("Check line " + (i + 1) + ". Use a valid JSON document or one complete request per line.");
      if (records.length >= 1000) throw new Error("Choose a file containing at most 1,000 requests.");
      records.push(doc);
    });
    return records;
  }
  function budget(inv, tier, trials, rounds, session) {
    var count = tier.single_technique ? 1 : inv.applicable.length;
    var matrix = tier.id === "agent" ? inv.agent_runs : null;
    var available = matrix ? matrix[rounds].filter(function (size) { return size <= session.max_runs; }).length : tier.max_trials;
    var attempts = Math.min(available, trials);
    var base = attempts * (count + session.controls);
    return { count: count, available: available, trials: attempts, base: base,
      max: matrix ? matrix[rounds][attempts - 1] : base };
  }
  root.ScanForm = { requests: requests, budget: budget };
})(typeof window === "undefined" ? module.exports : window);

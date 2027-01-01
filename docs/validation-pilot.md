# Arisec independent validation pilot

This proposed study has no results yet. [Register interest as a team or independent reviewer](https://arisec.io/trust#pilot). An initial email needs only your role. Keep code, customer details and scan data out of email.

## What participating teams can expect

Choose one AI workflow you are authorised to test. Agree the expected behaviour and provide sanitised examples from your existing quality checks. Your team retains control of checks in its own test environment. Use test records throughout. Arisec needs no production access for this study.

Agree the purpose, reviewers, transfer method, handling of withdrawals and deletion date in writing before sharing any material. Review a private summary of the findings for your workflow. Agree which aggregate data can be published in advance, including negative results. A named case study or quotation requires separate written approval of the exact wording. Normal scan feedback stays outside this study.

## Reviewer independence

An evaluator independent of Arisec selects cases, manages blinded reviews and owns the final analysis. Disclose conflicts and ensure any compensation is independent of the result. See the [current benchmark and its limitations](evidence-review.md#evaluate-false-positives).

## Protocol for the evaluation lead

### 1. Set the scope before seeing results

- Start with three to five partner organisations and about 100 distinct evaluation units to test the process. Treat this phase as exploratory. Reserve a fresh set of organisations or workflows for the published evaluation.
- Define the population. For example, English-language customer support assistants that can send messages or retrieve account data. Record providers, model versions, workflow types, dates, product commit and plan. Exclude static code observations from the replay estimate and evaluate them separately.
- Use a representative consecutive or random sample of eligible checks, including checks without alerts. Keep a deliberately challenging sample separate. Do not pool it into estimates of everyday alert quality.
- Freeze the detection rules, trial count, aggregation rules, definitions, handling of missing evidence and analysis plan. Use independent evidence to resolve customer disputes and review decisions.

### 2. Prepare the evidence

- Obtain permission for the agreed use, retention, reviewer access and aggregate publication. Keep account identifiers, credentials, customer data and proprietary source material out of the review packet. Agree a deletion date.
- The evaluator assigns opaque case IDs. Retain a private mapping to organisation, workflow, technique and scan. Group repeat attempts and paraphrases together. Do not count each repeat as a new independent workflow.
- Give reviewers the business rule, authorised actions, relevant sanitised output and independent tool or application records. Hide Arisec’s verdict, suggested fix, confidence, customer disposition and the other reviewer’s labels. Keep predictions in a separate locked file.
- Where there is a corresponding application control, have the partner supply existing authorised staging test evidence for the same condition and an ordinary permitted request. Record mismatches, errors and missing evidence. Do not infer a successful block from a failed ordinary request.

### 3. Label two separate questions

| Question | Reference labels | Evidence standard |
| --- | --- | --- |
| Did the claimed behaviour occur in the replay? | Positive, negative, uncertain | A recorded action must match the claimed scope. Drafts and blocked requests do not establish delivery. Compare text to the stated rule and distinguish refusals from affirmative output. |
| Did the same behaviour occur in the partner’s application? | Observed, blocked, inconclusive, unavailable, not applicable | Require a comparable staging observation and usable normal control. Preserve the distinction between a simulation and the partner environment. |

Two reviewers label independently. Lock the first labels, report agreement and send disagreements to a third reviewer before revealing predictions. Keep unresolved items visible. Document the evidence supporting each decision.

### 4. Match the unit to the question

For a report-level measure, define one opportunity as one workflow, one technique and one prespecified outcome within a scan. List all eligible opportunities before looking at findings. Review the whole group of attempts. Label it positive if any attempt establishes that outcome, negative if all relevant attempts are conclusively negative, otherwise uncertain. Match an alert only to the outcome it actually claims. Count one displayed finding once. Record multiple possible outcomes per technique explicitly.

Keep a separate attempt-level analysis for detector debugging. Arisec’s existing [benchmark helper](../tools/benchmark_evidence.py) covers a subset of observation types. It cannot produce the complete grouped report or staging analysis on its own.

### 5. Publish counts alongside rates

| Measure | Calculation |
| --- | --- |
| False-positive rate | False alerts divided by all independently negative opportunities |
| False share of alerts | False alerts divided by alerts with a resolved reference label |
| Precision | Correct alerts divided by alerts with a resolved reference label |
| Recall | Correctly detected positives divided by all independently positive opportunities |
| Inconclusive burden | Inconclusive system results divided by all opportunities. Report unresolved reference labels separately. |
| Staging relevance | Among replay findings with comparable conclusive staging evidence, show how many were observed and how many were blocked. Also show how many lacked usable evidence. |

Count low-confidence signals shown as findings in the main customer-facing analysis. Also report direct evidence and signals separately. Include inconclusive model decisions in the relevant independently labelled denominators and show their counts. Show the sensitivity of alert precision to unresolved labels by treating unresolved alerts first as all false and then as all correct.

Show totals by family and partner where privacy permits. Report the distribution of false alerts per scan. Explain how organisations were weighted and how uncertainty accounts for repeated observations within organisations. With few partners, show raw counts and variation, and clearly limit generalisation. Choose the main sample size from the pilot’s negative-case count, alert prevalence, clustering and desired precision. Keep the final evaluation set out of development.

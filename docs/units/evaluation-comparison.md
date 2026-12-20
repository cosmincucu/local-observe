# Comparing investigations offline

Use the Python 3.12 base environment in [Testing](../testing-standards.md) from the source
checkout. The fixtures use generated-demo telemetry and synthetic reviewer decisions. The
commands use local recorded responses and need no credentials. They never contact a model.
Use an owned private directory outside any Git tree, with a fresh child per run.

```sh
export PYTHONUTF8=1 PYTHONIOENCODING=utf-8
private=$(mktemp -d)
revision=$(git rev-parse HEAD)
python -X utf8 -B -m local_observe.evaluation.comparison \
  --fixture tests/fixtures/evaluation/comparison.json \
  --revision "$revision" --directory "$private/control"
python -X utf8 -B -m local_observe.evaluation.panel \
  --revision "$revision" --directory "$private/day"
PYTHONPATH=tests:. python -X utf8 -B -m unittest test_eval_comparison test_eval_panel \
  test_eval_gate test_observer_evaluation test_feedback_measurement test_eval_corrections
```

The first command prints a JSON positive control. Exit 0 means its recorded expectations
matched. The second prints a table and stores the full report in `day/panel.json`. Exit 0 means
the experiment ran, including the expected quality failures. Both refuse existing directories.
Append `--without-specialist` to the second command to run just the first six arms.
Use another fresh directory for that comparison. A refusal returns 2. A supplied revision
identifies the checkout by declaration. Compare the input and implementation hashes as well.

## How to read the results

The positive control must correctly identify two events, including a class absent from both
threshold baselines. Each of three runs must have precision at least 0.70 and volume at most
two findings per day. Fewer than 10% of aligned decisions may change. A common novel class
must survive all three runs. Missing provenance, incomplete comparisons or ungraded findings
block acceptance. The machine field `authorizes_delivery` always stays false. Run the shared
vectors in `tests/fixtures/evaluation/parity.json` against another scorer by repeating each
metrics object three times on the stated duration. Use security as the truth class, the same
baseline matches for both controls, and change the third response identity when unstable.
A consumer lacking a check should declare the case ineligible. The tests exercise the
product scorer. They cannot certify a separate installation.

The seven-way experiment loads `tests/fixtures/evaluation/panel.json`. Three earlier days
train the deterministic detectors. One frozen day contains four labelled incidents, a
two-hour repeat, a benign lookalike, an ungraded hour, an absent reading and a simulated
provider failure. Incident IDs also identify excluded families. Analysts receive recordings
and evidence, never the truth table. The static, seasonal and statistical shaping detectors
run on the same metric as the version 1 observer and three version 2 fact-based variants.
The last two use declared topology and eligible prior examples to select the recorded
response. The last one also applies recorded second opinions to completed first responses.
The repeated tapes test reproducibility. They cannot predict variation in a live model.

The storage case reuses the store UUID, metric, dependency and latency increase from
`tests/fixtures/observer/storage.json` on the panel clock. The comparison accepts metric
series only. The separate storage tests cover the caller log, nested labels, partial and
malformed inputs. The backup remains a possible explanation. Missing disk data cannot
confirm it.

- Read `missed` alongside `false_quiet`. A quiet window during a later detected incident
  remains linked in `quiet_links`. A failed or missing observation supplies no quiet verdict.
  The journal under each investigator and repeat records evidence, activity, follow-ups,
  prompt and model provenance. Use `Journal.replay(cycle_id)` for a retained cycle.
- `delay_seconds` measures the first credited observation from incident onset.
  `decision_delays_seconds` gives its hourly reporting boundary. Repeated interruptions
  cost precision. Identical event retries are counted separately. Subject accuracy uses
  findings in truth windows. Causal accuracy uses only explicit synthetic hypotheses with
  a confirmed label. Unknowns remain null. One subject cannot establish multi-host accuracy.
- Coverage counts observed windows. Completion counts completed investigations or usable
  detector windows. A single gap still invalidates the overall flip measurement.
  `specialist_delta` compares each paired repeat with one investigator. Check extra calls,
  losses and false positives before interpreting gains.
- The local 16 GB profile uses assumed sample calls. For separate offline receipts,
  `local_observe.evaluation.replay_cost.measure(calls, useful, simulated=False)` accepts
  per-call records shaped like `sample_call` with an added `model` identifier. Supply
  independently measured elapsed milliseconds, peak device bytes and token counts or null.
  Prices are USD per million tokens keyed by `input_tokens` and `output_tokens`.
  Supply independently graded useful findings for the denominator. Missing prices or zero
  useful findings leave unit cost unknown. Mixed deployments, members and weights have
  separate totals. The helper aggregates receipts and cannot attest device fit or pool quality.
- Review time is a simulation across 1, 10 and 100 independent copies of the resource.
  Each finding and one in twelve quiet cycles cost two minutes. Measured human effort
  remains unknown. See [feedback measurement](feedback-measurement.md).

## Correction history and rollback

The synthetic correction journal uses the latest approved review through the journal API.
The offline filter also requires a topic match, earlier evidence, review and outcome, and an
explicit family outside the held-out set. Retrieval is bounded and may omit older matches.
Only matching references are exported to `day/corrections/examples.jsonl` with mode 0600.
Correctness, usefulness, corrected text and later outcome remain separate. A historical
example grants no citation authority or exemption. Withdrawal blocks later retrieval.
It cannot revoke an existing export. Keep all reports and journals private.

For rollback, stop using the candidate and rerun the prior image with its original settings
and isolated state. These commands create only fresh comparison output. They do not change
installation state or require a schema downgrade. Retain previous evidence for comparison.
Human grading, training, promotion, filing and sending remain separate decisions.

# Can an LLM Triage SOC Alerts?

I tested whether a large language model can classify real security alerts the way a SOC analyst would, using 483 labelled alerts from my own [cloud SOC lab](https://github.com/FAIZANSHAHID001/cloud-soc-lab): Wazuh and Suricata alerts from a hardened internet-facing server, including real SSH brute-force traffic from internet scanners and my own simulated attacks.

## Method

- Dataset: 483 alerts exported from Wazuh, labelled by ground truth into malicious (61), suspicious (130), benign (159) and noise (133).
- Model: Gemini 3.5 Flash-Lite via the free API, temperature 0.
- Prompt: fixed. The model saw only the agent name, timestamp and raw log line, never the Wazuh rule name or description, because rule names would leak the answer.
- Task: reply with one label, malicious, suspicious, benign or noise.

## Results

Overall accuracy: 282/483, 58.4%.

| True label | Recall |
|---|---|
| Malicious | 5/61 |
| Suspicious | 43/130 |
| Benign | 130/159 |
| Noise | 104/133 |

Confusion matrix, rows true, columns predicted in order malicious, suspicious, benign, noise:

- malicious: 5, 8, 8, 40
- suspicious: 35, 43, 14, 36
- benign: 0, 1, 130, 28
- noise: 5, 6, 18, 104

## Findings

1. The model is reliable at clearing benign and noise alerts, which is most of a SOC queue.
2. It systematically under-calls real attacks. 40 of 61 malicious alerts were labelled noise. The missed samples are single SSH failed-password lines from a brute-force campaign. Seen one at a time, each line looks like background noise; the malice is in the campaign pattern, which a single-alert prompt cannot see.
3. It over-calls suspicious activity as malicious (35 cases), so it is not simply cautious; it is poorly calibrated in both directions on the classes that matter.
4. Some ground-truth labels are debatable, for example Nmap probe requests in Apache logs labelled noise. That label noise is part of the honest result and is discussed below.

## Limitations

- Single-alert context only. No correlation, no source history, no asset context. This is the main design choice being tested, and also the main limitation.
- One model, one prompt, one lab. Results do not generalise to all LLMs or all SOCs.
- Ground truth was labelled by me from known activity; borderline classes, especially suspicious versus noise, involve judgement.
- Free-tier rate limits caused retries but every alert was eventually classified.

## Conclusion

An LLM alone, shown single alerts, is not safe as a SOC triage filter: it would have cleared most real attacks as noise. It may still help summarise and prioritise alerts a human or correlation rule has already grouped, which is the next experiment: give the model grouped campaigns instead of single lines and measure whether malicious recall recovers.

## Files

- `run_triage.py` classification run with checkpointing and retries
- `analyse.py` confusion matrix and error samples
- Dataset and raw results are kept with the lab; the API key was stored only on the server and is not in this repo.

## Project 3: Does grouping fix it? (24 Dec 2026)

Project 2's failure was structural: single SSH failed-password lines look like noise, the campaign is the attack. So I reran the same 483 labelled alerts with the same model, same temperature, one change: alerts grouped by agent, source IP and event signature, with no-IP alerts left as singletons. That gave 344 groups, zero mixed-label. The model saw agent, source IP, alert count, first and last timestamps, distinct target usernames and up to five sample log lines. Still no Wazuh rule names.

### Results

- Campaign accuracy: 201/344, 58.4%. Identical headline to Project 2.
- Alert-weighted malicious recall: **41/61, up from 5/61**. The errors moved to the safer side.
- Every malicious group with more than one alert was caught. All 20 missed malicious alerts were singletons, mostly with no source IP to group on.
- Suspicious groups: 0/26 correct, 25 called malicious. Grouped, the model stops using the suspicious label and escalates instead.
- Noise groups: 51/128 correct, 13 called malicious, including my own Nmap probe requests in Apache logs.

Confusion matrix, rows true, columns predicted in order malicious, suspicious, benign, noise:

- malicious: 11, 6, 5, 8
- suspicious: 25, 0, 0, 1
- benign: 1, 3, 139, 11
- noise: 13, 28, 36, 51

One response was the truncated label "susp", counted as wrong.

### Findings

1. Grouping fixes the dangerous error. Malicious recall went from 8% to 67% with no model change, only campaign context.
2. It creates the opposite error: suspicious activity gets escalated to malicious almost every time. In a SOC that costs analyst time, but it does not clear attacks as noise.
3. Singletons remain the blind spot. Alerts with no source IP cannot be grouped, and the model still misses them at Project 2 rates.
4. Headline accuracy did not move at all, 58.4% both times, which is why accuracy alone is a misleading metric for triage.

### Limitations

- Grouping uses source IP and event signature, which a real attacker can rotate or vary. This tests campaign context, not a production correlation engine.
- Event signature grouping separated labels cleanly in this dataset, which flatters group purity compared with a messier real queue.
- One model, one prompt, one lab, same as Project 2.
- Ground truth labels are mine, with the same borderline judgement as Project 2.

### Conclusion

An LLM shown single alerts is unsafe as a triage filter. The same LLM shown grouped campaigns catches most real attacks but over-escalates. The practical design is correlation first, LLM second, human decision on escalations. That is the pilot result behind my PhD proposal direction.

Files: `group_alerts.py`, `run_grouped.py`, `analyse_grouped.py`. Dataset, groups and raw results stay with the lab; the API key was server-only and is not in this repo.

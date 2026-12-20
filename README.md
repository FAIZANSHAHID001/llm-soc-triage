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

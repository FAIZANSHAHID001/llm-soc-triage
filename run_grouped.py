import json, time, urllib.request, urllib.error, os

key = open('.env').read().strip().split('=', 1)[1]
groups = json.load(open('groups.json'))
out_file = 'grouped-results.json'
results = json.load(open(out_file)) if os.path.exists(out_file) else {}


def classify(g):
    prompt = (
        "You are a SOC analyst. Classify this grouped security alert campaign "
        "as malicious, suspicious, benign, or noise. Reply with only the label.\n\n"
        f"Agent: {g['agent']}\nSource IP: {g['source_ip']}\nAlert count: {g['count']}\n"
        f"First seen: {g['first_time']}\nLast seen: {g['last_time']}\n"
        f"Distinct target usernames ({len(g['distinct_usernames'])}): "
        f"{', '.join(g['distinct_usernames'])}\n"
        "Sample log lines:\n" + "\n".join(g['sample_logs'])
    )
    body = json.dumps({
        "contents": [{"parts": [{"text": prompt}]}],
        "generationConfig": {"temperature": 0},
    }).encode()
    req = urllib.request.Request(
        "https://generativelanguage.googleapis.com/v1beta/models/gemini-3.5-flash-lite:generateContent",
        data=body,
        headers={"Content-Type": "application/json", "x-goog-api-key": key},
    )
    resp = json.load(urllib.request.urlopen(req))
    return resp['candidates'][0]['content']['parts'][0]['text'].strip().lower()


for i, g in enumerate(groups):
    if str(i) in results:
        continue
    for attempt in range(5):
        try:
            results[str(i)] = classify(g)
            break
        except urllib.error.HTTPError as e:
            print(i, 'HTTP', e.code, 'retrying')
            time.sleep(20 if e.code == 429 else 5)
    if i % 20 == 0:
        json.dump(results, open(out_file, 'w'))
        print(i, '/', len(groups), 'done')
    time.sleep(1)

json.dump(results, open(out_file, 'w'))
correct = sum(1 for i, g in enumerate(groups) if results.get(str(i)) == g['majority_label'])
print('campaign accuracy:', correct, '/', len(groups),
      round(correct / len(groups) * 100, 1), '%')
mal_total = sum(g['label_mix'].get('malicious', 0) for g in groups)
mal_hit = sum(g['label_mix'].get('malicious', 0)
              for i, g in enumerate(groups) if results.get(str(i)) == 'malicious')
print('alert-weighted malicious recall:', mal_hit, '/', mal_total)
for label in ['malicious', 'suspicious', 'benign', 'noise']:
    idx = [i for i, g in enumerate(groups) if g['majority_label'] == label]
    hit = sum(1 for i in idx if results.get(str(i)) == label)
    print(label, 'groups', hit, '/', len(idx))

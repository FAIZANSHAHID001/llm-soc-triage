import json, time, urllib.request, urllib.error, os

key = open('.env').read().strip().split('=', 1)[1]
data = json.load(open('dataset-labelled.json'))
out_file = 'results.json'
results = json.load(open(out_file)) if os.path.exists(out_file) else {}

def classify(alert):
    prompt = (
        "You are a SOC analyst. Classify this security alert as malicious, "
        "suspicious, benign, or noise. Reply with only the label.\n\n"
        f"Agent: {alert.get('agent')}\nTime: {alert.get('timestamp')}\n"
        f"Log: {alert.get('full_log', '')[:1000]}"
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

for i, alert in enumerate(data):
    if str(i) in results:
        continue
    for attempt in range(5):
        try:
            results[str(i)] = classify(alert)
            break
        except urllib.error.HTTPError as e:
            print(i, 'HTTP', e.code, 'retrying')
            time.sleep(20 if e.code == 429 else 5)
    if i % 20 == 0:
        json.dump(results, open(out_file, 'w'))
        print(i, '/', len(data), 'done')
    time.sleep(1)

json.dump(results, open(out_file, 'w'))
correct = sum(1 for i, a in enumerate(data) if results.get(str(i)) == a['label'])
print('accuracy:', correct, '/', len(data), round(correct / len(data) * 100, 1), '%')
for label in ['malicious', 'suspicious', 'benign', 'noise']:
    idx = [i for i, a in enumerate(data) if a['label'] == label]
    hit = sum(1 for i in idx if results.get(str(i)) == label)
    print(label, hit, '/', len(idx))

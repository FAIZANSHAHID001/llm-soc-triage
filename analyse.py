import json

data = json.load(open('dataset-labelled.json'))
results = json.load(open('results.json'))
labels = ['malicious', 'suspicious', 'benign', 'noise']

print('true \\ pred', labels)
for t in labels:
    row = [sum(1 for i, a in enumerate(data)
               if a['label'] == t and results.get(str(i)) == p) for p in labels]
    print(t, row)

print()
print('--- malicious alerts the model missed, sample ---')
shown = 0
for i, a in enumerate(data):
    if a['label'] == 'malicious' and results.get(str(i)) != 'malicious' and shown < 5:
        print('pred:', results.get(str(i)), '|', a.get('full_log', '')[:160])
        shown += 1

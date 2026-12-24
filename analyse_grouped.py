import json, collections

groups = json.load(open('groups.json'))
results = json.load(open('grouped-results.json'))
labels = ['malicious', 'suspicious', 'benign', 'noise']

print('true \\ pred', labels)
for t in labels:
    row = [sum(1 for i, g in enumerate(groups)
               if g['majority_label'] == t and results.get(str(i)) == p)
           for p in labels]
    print(t, row)

print()
print('--- malicious groups not called malicious ---')
for i, g in enumerate(groups):
    if g['majority_label'] == 'malicious' and results.get(str(i)) != 'malicious':
        print('pred:', results.get(str(i)), '| count', g['count'],
              '| ip', g['source_ip'], '|', g['sample_logs'][0][:140])

print()
print('--- suspicious groups, what model called them ---')
print(collections.Counter(results.get(str(i)) for i, g in enumerate(groups)
                          if g['majority_label'] == 'suspicious'))

print('--- noise groups called malicious ---')
for i, g in enumerate(groups):
    if g['majority_label'] == 'noise' and results.get(str(i)) == 'malicious':
        print('count', g['count'], '| ip', g['source_ip'], '|',
              g['sample_logs'][0][:140])

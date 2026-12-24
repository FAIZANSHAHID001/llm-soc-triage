import json, re, collections

data = json.load(open('dataset-labelled.json'))
ip_re = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')
user_re = re.compile(r'(?:invalid user|user) (\S+)')


def signature(log):
    s = ip_re.sub('IP', log)
    s = re.sub(r'\d+', 'N', s)
    s = re.sub(r'(invalid user|user) \S+', r'\1 USER', s)
    return s[:120]


groups = {}
for i, a in enumerate(data):
    log = a.get('full_log', '')
    ips = ip_re.findall(log)
    if ips:
        key = (a.get('agent'), ips[0], signature(log))
    else:
        key = (a.get('agent'), 'none', str(i))
    groups.setdefault(key, []).append(i)

out = []
for (agent, src, sig), idx in sorted(groups.items(), key=lambda kv: -len(kv[1])):
    labels = collections.Counter(data[i]['label'] for i in idx)
    users = sorted({m for i in idx for m in user_re.findall(data[i].get('full_log', ''))})
    out.append({'agent': agent, 'source_ip': src, 'alert_indexes': idx,
                'count': len(idx), 'label_mix': dict(labels),
                'majority_label': labels.most_common(1)[0][0],
                'distinct_usernames': users[:20],
                'first_time': data[idx[0]].get('timestamp'),
                'last_time': data[idx[-1]].get('timestamp'),
                'sample_logs': [data[i].get('full_log', '')[:300] for i in idx[:5]]})

json.dump(out, open('groups.json', 'w'), indent=1)
print('alerts:', len(data), 'groups:', len(out))
for g in out[:15]:
    print(g['count'], g['agent'], g['source_ip'], g['label_mix'],
          'users:', len(g['distinct_usernames']))
mixed = [g for g in out if len(g['label_mix']) > 1]
print('mixed-label groups:', len(mixed))

import os, json, pathlib, sys
base = r'C:\PRACHI\PQC_LAB\results'
records = []
for entry in os.listdir(base):
    if entry.startswith('URE-'):
        folder = os.path.join(base, entry)
        if os.path.isdir(folder):
            analysis_path = os.path.join(folder, 'analysis.json')
            if os.path.exists(analysis_path):
                with open(analysis_path, 'r') as f:
                    try:
                        data = json.load(f)
                    except Exception as e:
                        print(f'Error loading {analysis_path}: {e}', file=sys.stderr)
                        continue
                parts = entry.split('-')
                # Expected format: URE-YYYYMMDD-<scenario>-NNN
                scenario = parts[3] if len(parts) >= 4 else 'UNKNOWN'
                records.append({
                    'folder': entry,
                    'scenario': scenario,
                    'policy_assessment': data.get('policy_assessment'),
                    'fallback_classification': data.get('fallback_classification'),
                    'findings': data.get('findings'),
                    'tamper_proxy_stats': data.get('tamper_proxy_stats')
                })
print(json.dumps(records, indent=2))

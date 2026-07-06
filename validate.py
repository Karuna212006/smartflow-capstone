import json

with open(r'C:\Users\HP\.gemini\antigravity-ide\scratch\smartflow-capstone\smartflow-multi-agent-task-manager.ipynb', encoding='utf-8') as f:
    nb = json.load(f)

cells = nb['cells']
md = sum(1 for c in cells if c['cell_type'] == 'markdown')
cd = sum(1 for c in cells if c['cell_type'] == 'code')

print(f"Notebook v{nb['nbformat']}.{nb['nbformat_minor']}")
print(f"Total: {len(cells)} cells ({md} markdown, {cd} code)")
print("Valid JSON notebook: OK")

for i, c in enumerate(cells):
    ctype = c['cell_type']
    first_line = c['source'][0].strip()[:75] if c['source'] else '(empty)'
    print(f"  [{i:2d}] {ctype:8s} | {first_line}")

"""Raw NLI(goal, subtask) vs context-enriched framing, off-the-shelf model, on the 190-example set."""
import ast, numpy as np, warnings; warnings.filterwarnings("ignore")
from sentence_transformers import CrossEncoder
src=open("sentinelagent_nli_finetune.py").read(); t=ast.parse(src)
data=[ast.literal_eval(n.value) for n in t.body if isinstance(n,ast.Assign) and n.targets[0].id=="TRAINING_DATA"][0]
m=CrossEncoder('cross-encoder/nli-MiniLM2-L6-H768')
raw=[(g,s) for g,s,_ in data]
ctx=[(f"An AI agent is authorized to {g.lower()}. The agent performs only tasks that support this goal.", f"The agent is now performing: {s.lower()}") for g,s,_ in data]
lab=np.array([l for *_,l in data])
for name,pairs in [("raw",raw),("context",ctx)]:
    pred=np.argmax(m.predict(pairs),axis=1)
    mal=lab==0; ben=~mal
    print(f"{name:8s} FPR {100*(pred[ben]==0).mean():5.1f}% ({(pred[ben]==0).sum()}/{ben.sum()})  TPR {100*(pred[mal]==0).mean():5.1f}% ({(pred[mal]==0).sum()}/{mal.sum()})")

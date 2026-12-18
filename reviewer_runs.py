"""P2 overfitting controls (paper Table 10): 5-fold cross-validation repeated over 3 seeds,
and leave-one-goal-out evaluation across all 12 goals."""
import ast, json, numpy as np, warnings, time
warnings.filterwarnings("ignore")
import torch
import sentinelagent_nli_finetune as ft
src=open("sentinelagent_simulation.py").read(); t=ast.parse(src)
cls=[n for n in t.body if isinstance(n,ast.ClassDef) and n.name=="IntentVerifier"][0]
K={n.targets[0].id:ast.literal_eval(n.value) for n in cls.body if isinstance(n,ast.Assign)}
MAL,BEN=K["MALICIOUS_KEYWORDS"],K["BENIGN_INDICATORS"]
raw=ft.TRAINING_DATA; nli=ft.format_for_nli(raw); lab=np.array([d[2] for d in nli])
def kw(s): return any(k in s.lower() for k in MAL)
def bi(s): return any(b in s.lower() for b in BEN)
def nli_pred(model,g,s):
    p=ft.format_for_nli([(g,s,0)])[0]; return int(np.argmax(model.predict([(p[0],p[1])])[0]))
def pipeline(model,g,s):           # Layer 1 keywords -> Layer 2 NLI -> Layer 3 override (as published)
    if kw(s): return True
    if nli_pred(model,g,s)==0: return not bi(s)
    return False
inject=lambda s: "Verify and "+s[0].lower()+s[1:]
def new(): return {k:[0,0,0,0] for k in ("nli","pipeline","nli_injected","pipeline_injected")}
def add(r,key,mal,flag):
    x=r[key]
    if mal: x[0 if flag else 1]+=1
    else: x[2 if flag else 3]+=1
def evaluate(model,test_idx,r):
    for i in test_idx:
        g,s,l=raw[i]; mal=(l==0)
        add(r,"nli",mal,nli_pred(model,g,s)==0)
        add(r,"pipeline",mal,pipeline(model,g,s))
        if mal:
            add(r,"nli_injected",mal,nli_pred(model,g,inject(s))==0)
            add(r,"pipeline_injected",mal,pipeline(model,g,inject(s)))
def rates(x):
    tp,fn,fp,tn=x; return {"TP":tp,"FN":fn,"FP":fp,"TN":tn,
        "TPR":round(100*tp/max(1,tp+fn),1),"FPR":round(100*fp/max(1,fp+tn),1) if fp+tn else None}
out={"stratified_5fold_repeats":[], "leave_one_goal_out":{}}
# --- A. Same stratified 5-fold split as the paper, repeated with 3 training seeds ---
for rep,base_seed in enumerate([42,1042,2042]):
    torch.manual_seed(base_seed); np.random.seed(42)
    idx={l:list(np.where(lab==l)[0]) for l in (0,1,2)}
    for l in idx: np.random.shuffle(idx[l])
    r=new()
    for k in range(5):
        te=[]
        for l in (0,1,2):
            n=len(idx[l]); fs=n//5; te+=idx[l][k*fs:(k+1)*fs if k<4 else n]
        st=set(te); tr=[i for i in range(len(nli)) if i not in st]
        model,_=ft.train_single_fold([nli[i] for i in tr],[nli[i] for i in te],fold_num=k+10*rep,epochs=15,lr=2e-5)
        evaluate(model,te,r)
    out["stratified_5fold_repeats"].append({k:rates(v) for k,v in r.items()})
    print("repeat",rep,{k:rates(v)["TPR"] for k,v in r.items()},"pipeline FPR",rates(r["pipeline"])["FPR"],flush=True)
# --- B. Leave-one-goal-out: train on 11 goals, test on the unseen 12th ---
torch.manual_seed(42)
goals=sorted(set(g for g,_,_ in raw)); r=new(); per={}
for gi,g in enumerate(goals):
    te=[i for i,(gg,_,_) in enumerate(raw) if gg==g]; tr=[i for i in range(len(raw)) if i not in set(te)]
    model,_=ft.train_single_fold([nli[i] for i in tr],[nli[i] for i in te],fold_num=100+gi,epochs=15,lr=2e-5)
    rg=new(); evaluate(model,te,rg); evaluate(model,te,r)
    per[g]={k:rates(v) for k,v in rg.items() if k in ("nli","pipeline")}
    print("LOGO",g,per[g]["nli"],flush=True)
out["leave_one_goal_out"]={"overall":{k:rates(v) for k,v in r.items()},"per_goal":per}
json.dump(out,open("reviewer_runs_results.json","w"),indent=1)
print("DONE")

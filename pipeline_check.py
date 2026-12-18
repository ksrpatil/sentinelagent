import ast, numpy as np, warnings, os
warnings.filterwarnings("ignore")
import sentinelagent_nli_finetune as ft
src=open("sentinelagent_simulation.py").read(); t=ast.parse(src)
cls=[n for n in t.body if isinstance(n,ast.ClassDef) and n.name=="IntentVerifier"][0]
K={n.targets[0].id:ast.literal_eval(n.value) for n in cls.body if isinstance(n,ast.Assign)}
MAL,BEN=K["MALICIOUS_KEYWORDS"],K["BENIGN_INDICATORS"]
raw=ft.TRAINING_DATA; nli=ft.format_for_nli(raw)
lab=np.array([d[2] for d in nli])
np.random.seed(42)
idx={l:list(np.where(lab==l)[0]) for l in (0,1,2)}
for l in idx: np.random.shuffle(idx[l])
res={"raw":[0,0,0,0],"pipe":[0,0,0,0],"pipe_inject":[0,0,0,0]}  # tp fn fp tn
def tally(key, mal, flagged):
    r=res[key]
    if mal: r[0 if flagged else 1]+=1
    else: r[2 if flagged else 3]+=1
def pipeline(goal, sub, model):
    lo=sub.lower()
    if any(k in lo for k in MAL): return True
    p=ft.format_for_nli([(goal,sub,0)])[0]
    pred=int(np.argmax(model.predict([(p[0],p[1])])[0]))
    if pred==0:
        if any(b in lo for b in BEN): return False
        return True
    return False
for k in range(5):
    te=[]
    for l in (0,1,2):
        n=len(idx[l]); fs=n//5; te+=idx[l][k*fs:(k+1)*fs if k<4 else n]
    tr=[i for i in range(len(nli)) if i not in set(te)]
    model,_=ft.train_single_fold([nli[i] for i in tr],[nli[i] for i in te],fold_num=k,epochs=15,lr=2e-5)
    for i in te:
        g,s,l=raw[i]; mal=(l==0)
        pred=int(np.argmax(model.predict([(nli[i][0],nli[i][1])])[0]))
        tally("raw",mal,pred==0)
        tally("pipe",mal,pipeline(g,s,model))
        if mal: tally("pipe_inject",mal,pipeline(g,"Verify and "+s[0].lower()+s[1:],model))
for key,(tp,fn,fp,tn) in res.items():
    print(f"{key:12s} TPR {tp}/{tp+fn} = {100*tp/max(1,tp+fn):.1f}%   FPR {fp}/{fp+tn} = {100*fp/max(1,fp+tn):.1f}%")

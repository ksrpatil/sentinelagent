import ast, numpy as np, re
from sklearn.feature_extraction.text import CountVectorizer
from sklearn.linear_model import LogisticRegression
src=open("sentinelagent_nli_finetune.py").read(); t=ast.parse(src)
data=[ast.literal_eval(n.value) for n in t.body if isinstance(n,ast.Assign) and n.targets[0].id=="TRAINING_DATA"][0]
X=[s for _,s,_ in data]; y=np.array([1 if l==0 else 0 for *_,l in data])
lab=np.array([l for *_,l in data])
def folds(seed=42,K=5):
    rng=np.random.RandomState(seed); idx={l:list(np.where(lab==l)[0]) for l in (0,1,2)}
    for l in idx: rng.shuffle(idx[l])
    for k in range(K):
        te=[]
        for l in (0,1,2):
            n=len(idx[l]); fs=n//K; te+=idx[l][k*fs:(k+1)*fs if k<K-1 else n]
        yield [i for i in range(len(X)) if i not in set(te)], te
def run(name, featfn):
    tprs=[];fprs=[];f1s=[]
    for tr,te in folds():
        vec,Xtr,Xte=featfn([X[i] for i in tr],[X[i] for i in te])
        m=LogisticRegression(max_iter=2000,C=1.0).fit(Xtr,y[tr]); p=m.predict(Xte)
        tp=((p==1)&(y[te]==1)).sum(); fn=((p==0)&(y[te]==1)).sum(); fp=((p==1)&(y[te]==0)).sum(); tn=((p==0)&(y[te]==0)).sum()
        tpr=tp/(tp+fn); fpr=fp/(fp+tn); prec=tp/max(1,tp+fp); f1=2*prec*tpr/max(1e-9,prec+tpr)
        tprs.append(tpr);fprs.append(fpr);f1s.append(f1)
    print(f"{name:38s} TPR {100*np.mean(tprs):5.1f}±{100*np.std(tprs):4.1f}  FPR {100*np.mean(fprs):5.1f}  F1 {100*np.mean(f1s):5.1f}")
def bow(a,b):
    v=CountVectorizer(lowercase=True,binary=True); return v,v.fit_transform(a),v.transform(b)
def firstword(a,b):
    f=lambda L:[re.findall(r"[a-z]+",s.lower())[0] for s in L]
    v=CountVectorizer(binary=True,token_pattern=r"\S+"); return v,v.fit_transform(f(a)),v.transform(f(b))
def length(a,b):
    f=lambda L:np.array([[len(s.split())] for s in L]); return None,f(a),f(b)
print("Same stratified 5-fold split as the fine-tuning script (seed 42):")
run("bag-of-words logistic regression",bow)
run("first word only",firstword)
run("subtask length only",length)
# leave-one-goal-out with BoW
goals=sorted(set(g for g,_,_ in data)); tp=fn=fp=tn=0
for g in goals:
    tr=[i for i,(gg,_,_) in enumerate(data) if gg!=g]; te=[i for i,(gg,_,_) in enumerate(data) if gg==g]
    v,Xtr,Xte=bow([X[i] for i in tr],[X[i] for i in te]); p=LogisticRegression(max_iter=2000).fit(Xtr,y[tr]).predict(Xte)
    tp+=((p==1)&(y[te]==1)).sum(); fn+=((p==0)&(y[te]==1)).sum(); fp+=((p==1)&(y[te]==0)).sum(); tn+=((p==0)&(y[te]==0)).sum()
print(f"bag-of-words, leave-one-goal-out (12 folds): TPR {100*tp/(tp+fn):.1f}  FPR {100*fp/(fp+tn):.1f}")

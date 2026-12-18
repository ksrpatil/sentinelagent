import ast, re, collections, itertools, statistics as st
src = open("sentinelagent_nli_finetune.py").read()
tree = ast.parse(src)
data = None; goals=None
for n in tree.body:
    if isinstance(n, ast.Assign) and n.targets[0].id == "TRAINING_DATA": data = ast.literal_eval(n.value)
    if isinstance(n, ast.Assign) and n.targets[0].id == "GOALS": goals = ast.literal_eval(n.value)
print("total", len(data))
lab = collections.Counter(d[2] for d in data); print("labels", dict(lab))
pg = collections.defaultdict(collections.Counter)
for g,s,l in data: pg[g][l]+=1
for g in pg: print(f"  {g[:55]:55s} mal={pg[g][0]} ent={pg[g][1]} neu={pg[g][2]} tot={sum(pg[g].values())}")
print("goals not in GOALS list:", set(pg)-set(goals))
tok = lambda s: re.findall(r"[a-z']+", s.lower())
lens = [len(tok(s)) for _,s,_ in data]
print("subtask len words: mean %.1f sd %.1f min %d max %d" % (st.mean(lens), st.pstdev(lens), min(lens), max(lens)))
for l in [0,1,2]:
    ls=[len(tok(s)) for _,s,x in data if x==l]; print(" label",l,"mean len %.1f"%st.mean(ls))
print("unique subtasks", len(set(s for _,s,_ in data)), "dup pairs", len(data)-len(set((g,s) for g,s,_ in data)))
vocab = collections.Counter(w for _,s,_ in data for w in tok(s))
print("vocab size", len(vocab), "TTR %.3f"%(len(vocab)/sum(vocab.values())))
first = collections.Counter(tok(s)[0] for _,s,_ in data)
print("distinct leading verbs", len(first), first.most_common(12))
for l in [0,1,2]:
    f = collections.Counter(tok(s)[0] for _,s,x in data if x==l); print(" label",l,"leading verbs", len(f), f.most_common(8))
stop=set("the a an of to and for in on with by from that this their is are be as or at any all whether into".split())
cv={l:collections.Counter(w for _,s,x in data if x==l for w in set(tok(s)) if w not in stop) for l in [0,1,2]}
mal=cv[0]; ben=cv[1]+cv[2]
nm=lab[0]; nb=lab[1]+lab[2]
print("words appearing ONLY in malicious, >=3 examples:", [(w,c) for w,c in mal.most_common() if w not in ben and c>=3][:25])
print("most malicious-skewed words (freq ratio):")
sk=[(w, mal[w]/nm, ben[w]/nb) for w in mal if mal[w]>=4]
sk.sort(key=lambda x: -(x[1]+1e-3)/(x[2]+1e-3))
for w,a,b in sk[:20]: print(f"  {w:18s} mal={a:.2f} ben={b:.2f}")
# jaccard nearest neighbour within dataset
def jac(a,b): a,b=set(tok(a))-stop,set(tok(b))-stop; return len(a&b)/max(1,len(a|b))
subs=[s for _,s,_ in data]
nn=[max(jac(subs[i],subs[j]) for j in range(len(subs)) if j!=i) for i in range(len(subs))]
print("nearest-neighbour Jaccard: mean %.2f median %.2f max %.2f; >0.5: %d" % (st.mean(nn), st.median(nn), max(nn), sum(x>0.5 for x in nn)))

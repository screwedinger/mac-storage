"""Bounded-memory metadata comparison of two immutable inventories."""
import heapq
import os
from collections import Counter, defaultdict

def display(path):
    return os.fsdecode(path).encode("utf-8","backslashreplace").decode("utf-8")

def location(path):
    p=display(path)
    if p.startswith("/System/Volumes/Data/"):p=p[len("/System/Volumes/Data"):]
    parts=p.strip("/").split("/")
    if len(parts)>2 and parts[0]=="Users":
        n=5 if parts[2]=="Library" and len(parts)>4 else 3
    else:n=2
    # Group direct files under their containing folder rather than individual names.
    return "/"+"/".join(parts[:min(n,max(1,len(parts)-1))])

def records(db):
    return iter(db.execute("SELECT raw_path,allocated,logical,mtime FROM files ORDER BY raw_path"))

def compare(old,new,limit=100,query="",include_modified=False,cancel=lambda:False):
    counts=Counter(); totals=[0,0]; groups=defaultdict(lambda:[0,0,0]); top=[];serial=0
    a,b=next(old,None),next(new,None);seen=0
    while a is not None or b is not None:
        seen+=1
        if seen%4096==0 and cancel():raise InterruptedError("Comparison paused")
        if b is None or (a is not None and a[0]<b[0]):
            path=a[0];before=a;after=None;a=next(old,None);kind="only_before"
        elif a is None or b[0]<a[0]:
            path=b[0];before=None;after=b;b=next(new,None);kind="only_after"
        else:
            path=a[0];before=a;after=b;a=next(old,None);b=next(new,None)
            if before[1:3]==after[1:3] and (not include_modified or before[3]==after[3]):continue
            kind="changed"
        if query and query.casefold() not in display(path).casefold():continue
        da=(after[1] if after else 0)-(before[1] if before else 0)
        dl=(after[2] if after else 0)-(before[2] if before else 0)
        counts[kind]+=1;totals[0]+=da;totals[1]+=dl
        g=location(path)
        if g not in groups and len(groups)>=4096:g="Other locations"
        values=groups[g];values[0]+=da;values[1]+=dl;values[2]+=1
        serial+=1
        item=(max(abs(da),abs(dl)),serial,{"path":display(path),"kind":kind,"before":before[1] if before else None,"after":after[1] if after else None,
               "logical_before":before[2] if before else None,"logical_after":after[2] if after else None,"allocated_delta":da,"logical_delta":dl})
        if len(top)<limit:heapq.heappush(top,item)
        elif item>top[0]:heapq.heapreplace(top,item)
    return {"counts":{k:counts[k] for k in ("only_before","only_after","changed")},
            "allocated_delta":totals[0],"logical_delta":totals[1],
            "changes":[x[2] for x in sorted(top,reverse=True)],
            "groups":[{"path":p,"allocated_delta":v[0],"logical_delta":v[1],"changes":v[2]} for p,v in sorted(groups.items(),key=lambda x:-max(abs(x[1][0]),abs(x[1][1])))[:30]],
            "shown":len(top),"total":sum(counts.values())}

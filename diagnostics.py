"""One-time macOS process and thermal snapshot, no command-line arguments collected."""
import datetime, os, re, sys
import power

def parse_ps(raw):
    rows=[]
    for line in raw.splitlines():
        m=re.match(r"\s*(\d+)\s+(\d+)\s+([\d.]+)\s+(\d+)\s+(.+)",line)
        if not m: continue
        pid,ppid,cpu,rss,comm=m.groups()
        bundle=re.search(r"(?:^|/)([^/]+\.app)/",comm)
        rows.append({"pid":int(pid),"ppid":int(ppid),"name":os.path.basename(comm),"app":bundle.group(1)[:-4] if bundle else None,"cpu_percent":float(cpu),"rss_bytes":int(rss)*1024})
    return rows

def parse_top(raw):
    rows={}
    # Only the final interval; power is a relative heuristic, not watts.
    for line in raw.splitlines():
        if line.strip().startswith("PID"):
            rows={}
            continue
        m=re.match(r"\s*(\d+)\s+(.+?)\s+([\d.]+)\s+([\d.]+)\s*$",line)
        if m:
            pid,_,cpu,score=m.groups(); rows[int(pid)]={"cpu_sample_percent":float(cpu),"power_score":float(score)}
    return rows

def collect(share=False):
    result={"timestamp_utc":datetime.datetime.now(datetime.timezone.utc).isoformat(),"available":False,"processes":[],"apps":[],"thermal":{},"note":"RSS may count shared pages repeatedly; CPU is per core; process power score is a relative top heuristic, not watts or historical energy."}
    if sys.platform!="darwin" or share: return result
    def run(*args,timeout=8):
        return (power.run(*args,timeout=timeout) or b"").decode("utf-8","replace")
    rows=parse_ps(run("/bin/ps","-axo","pid=,ppid=,%cpu=,rss=,comm="))
    top=parse_top(run("/usr/bin/top","-l","2","-s","1","-n","100","-o","power","-stats","pid,command,cpu,power",timeout=10))
    groups={}
    for r in rows:
        r.update(top.get(r["pid"],{}))
        if r["app"]:
            g=groups.setdefault(r["app"],{"name":r["app"],"processes":0,"rss_bytes":0,"cpu_percent":0.0,"power_score":None,"power_sampled_processes":0})
            g["processes"]+=1;g["rss_bytes"]+=r["rss_bytes"];g["cpu_percent"]+=r["cpu_percent"]
            if "power_score" in r: g["power_score"]=(g["power_score"] or 0)+r["power_score"];g["power_sampled_processes"]+=1
    therm=run("/usr/bin/pmset","-g","therm")
    result.update(available=bool(rows),processes=rows,apps=sorted(groups.values(),key=lambda a:-a["rss_bytes"]),power_score_available=bool(top),thermal={"available":bool(therm),"warnings":[x.strip() for x in therm.splitlines() if re.search(r"warning|CPU_Speed_Limit|CPU_Scheduler_Limit|CPU_Available_CPUs",x,re.I)][:20],"temperature_c":None})
    return result

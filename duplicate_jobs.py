"""Session-only duplicate scan jobs; explicit start, progress, no file changes."""
import threading
import time
import cleanup_actions

class DuplicateJobs:
    def __init__(self,store,home):
        self.store=store;self.home=home;self.lock=threading.Lock();self.jobs={}
    def status(self,key):
        with self.lock:
            job=self.jobs.get(key)
            return dict(job) if job else {"state":"idle"}
    def start(self,key,min_bytes):
        min_bytes=max(1,int(min_bytes))
        # Validate index before starting, so old JSON users get an actionable error.
        db,_=self.store.index_connection(key);db.close()
        with self.lock:
            if any(j["state"]=="running" for j in self.jobs.values()):
                if self.jobs.get(key,{}).get("state")=="running":return dict(self.jobs[key])
                raise ValueError("Another duplicate scan is running")
            self.jobs={key:{"state":"running","min_bytes":min_bytes,"progress":{"candidates":0,"hashed":0,"skipped":0,"groups_found":0}}}
        threading.Thread(target=self._run,args=(key,min_bytes),daemon=True).start()
        return self.status(key)
    def _run(self,key,min_bytes):
        start=time.monotonic()
        def progress(p):
            with self.lock:self.jobs[key]["progress"]={**p,"elapsed_seconds":round(time.monotonic()-start,1)}
        try:
            db,_=self.store.index_connection(key)
            try:result=cleanup_actions.duplicates(db,self.home,self.store.directory,min_bytes,progress=progress)
            finally:db.close()
            result["redundant_logical_bytes"]=sum((len(g["files"])-1)*g["logical_bytes"] for g in result["groups"])
            with self.lock:self.jobs[key].update(state="completed",result=result,elapsed_seconds=round(time.monotonic()-start,1))
        except Exception as e:
            with self.lock:self.jobs[key].update(state="failed",reason=type(e).__name__,elapsed_seconds=round(time.monotonic()-start,1))

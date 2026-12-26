"""Local desktop inventory dashboard. Network refresh runs off the UI thread."""
import argparse
import queue
import threading
from pathlib import Path
from commander.inventory import connect, inventory
from commander.refresh import run
from commander.diagnostics import Diagnostics

def display_rows(nodes, presence):
    return [(n["identity"],n["name"],n["ipv4"] or "",n["ipv6"] or "",
             presence.get(n["identity"],"Unknown"),
             ", ".join(s["name"] for s in n["services"])) for n in nodes]

def main():
    import tkinter as tk
    from tkinter import ttk
    p=argparse.ArgumentParser()
    p.add_argument("--db",default="~/.connection-commander/inventory.sqlite")
    p.add_argument("--client",default="tailscale")
    p.add_argument("--socket")
    a=p.parse_args()
    root=tk.Tk()
    root.title("JNS Connection Commander")
    root.geometry("1000x500")
    stop=threading.Event()
    events=queue.Queue(maxsize=32)
    log=Diagnostics(Path(a.db).expanduser().parent/"events.jsonl")
    log.record("startup")
    status=tk.StringVar(value="Waiting for client status")
    ttk.Label(root,text="Connection Commander",font=("TkDefaultFont",18)).pack(anchor="w",padx=12,pady=10)
    ttk.Label(root,textvariable=status).pack(anchor="w",padx=12)
    columns=("name","ipv4","ipv6","status","services")
    tree=ttk.Treeview(root,columns=columns,show="headings")
    for col in columns:
        tree.heading(col,text=col.upper())
        tree.column(col,width=180)
    tree.pack(fill="both",expand=True,padx=12,pady=12)
    presence={}
    def notify(event):
        log.refresh_event(event)
        try: events.put_nowait(event)
        except queue.Full: pass
    worker=threading.Thread(target=run,args=(a.db,stop,notify),kwargs={"executable":a.client,"socket_path":a.socket},daemon=True)
    def redraw():
        db=connect(a.db)
        try: rows=display_rows(inventory(db),presence)
        finally: db.close()
        selected=tree.selection()
        tree.delete(*tree.get_children())
        for identity,*values in rows:
            tree.insert("","end",iid=identity,values=values)
        for identity in selected:
            if tree.exists(identity): tree.selection_add(identity)
    def poll():
        changed=False
        while True:
            try: event=events.get_nowait()
            except queue.Empty: break
            presence.clear()
            if event["ok"]:
                for peer in event["result"]["peers"]:
                    online=peer["online"]
                    presence[peer["identity"]]="Online" if online is True else "Offline" if online is False else "Unknown"
                status.set("Client connected; inventory refreshed")
            else:
                status.set("Client unavailable; showing cached inventory")
            changed=True
        if changed: redraw()
        root.after(500,poll)
    def close():
        stop.set()
        status.set("Stopping background refresh...")
        def finish():
            if worker.is_alive(): root.after(100,finish)
            else:
                log.record("shutdown")
                log.close()
                root.destroy()
        finish()
    root.protocol("WM_DELETE_WINDOW",close)
    redraw()
    worker.start()
    root.after(500,poll)
    root.mainloop()

if __name__=="__main__":
    main()

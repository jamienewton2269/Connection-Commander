"""Local direct-only directory dashboard. Never runs the legacy VPN client."""
import datetime
import queue
import threading
import time
from commander.presence import fetch_devices
from commander.direct_launch import connect_native
from commander.local_networks import detect
from commander.ssh_profiles import load_aliases

SERVICES=("rdp","ru","ssh","vnc")
LABELS={"rdp":"▣ RDP","ru":"▣ RU","ssh":">_ SSH","vnc":"▣ VNC"}

def row_model(record, current=True):
    seen=datetime.datetime.fromtimestamp(record["last_seen"],datetime.timezone.utc)
    return {"name":record["name"],"state":("Online" if record["online"] else "Offline") if current else "Unknown",
            "seen":seen.strftime("%d %b %Y %H:%M:%S UTC"),
            "icons":[(kind,current and record["online"]) for kind in SERVICES if kind in record["services"]]}

def show(server,identity,token,ssh_aliases=None):
    ssh_aliases=ssh_aliases or {}
    import tkinter as tk
    from tkinter import ttk
    root=tk.Tk()
    root.title("Connection Commander")
    root.geometry("940x490")
    root.minsize(820,300)
    root.configure(background="#eef2f6")
    style=ttk.Style(root)
    style.configure("Title.TLabel",font=("Segoe UI",19,"bold"),background="#eef2f6",foreground="#142238")
    style.configure("Sub.TLabel",background="#eef2f6",foreground="#53657b")
    style.configure("Online.TLabel",foreground="#167348")
    style.configure("Offline.TLabel",foreground="#9e3038")
    style.configure("Unknown.TLabel",foreground="#8a6928")
    style.configure("Badge.TButton",padding=(4,3))
    header=ttk.Frame(root,padding=(16,12))
    header.pack(fill="x")
    ttk.Label(header,text="Connection Commander",font=("Segoe UI",18,"bold")).pack(anchor="w")
    ttk.Label(header,text=(server if isinstance(server,str) else " / ".join(server.origins))+"  •  Direct connections only").pack(anchor="w")
    status=tk.StringVar(value="Connecting to directory…")
    top=ttk.Frame(root,padding=(16,4));top.pack(fill="x")
    ttk.Label(top,textvariable=status).pack(side="left")
    event_queue=queue.Queue()
    stop=threading.Event()
    refresh=threading.Event()
    refresh.set()
    ttk.Button(top,text="Refresh",command=refresh.set).pack(side="right")
    panel=ttk.Frame(root,padding=(16,8));panel.pack(fill="both",expand=True)
    canvas=tk.Canvas(panel,highlightthickness=1,highlightbackground="#cbd5e1",background="white")
    scroll=ttk.Scrollbar(panel,orient="vertical",command=canvas.yview)
    scroll.pack(side="right",fill="y");canvas.pack(side="left",fill="both",expand=True)
    canvas.configure(yscrollcommand=scroll.set)
    table=ttk.Frame(canvas,padding=8)
    window=canvas.create_window((0,0),window=table,anchor="nw")
    table.bind("<Configure>",lambda e:canvas.configure(scrollregion=canvas.bbox("all")))
    canvas.bind("<Configure>",lambda e:canvas.itemconfigure(window,width=e.width))
    for col,weight in enumerate((3,1,3,3)):table.columnconfigure(col,weight=weight)
    bottom=ttk.Frame(root,padding=(16,5));bottom.pack(fill="x")
    ttk.Label(bottom,text="SSH username (optional):").pack(side="left")
    username=tk.StringVar()
    ttk.Entry(bottom,textvariable=username,width=20).pack(side="left",padx=6)
    message=tk.StringVar(value="Select a technology icon to open its local client.")
    ttk.Label(root,textvariable=message,wraplength=740,padding=(16,4)).pack(fill="x")
    records=[]
    current=False
    busy=set()
    def launch_device(target,kind):
        if not current or target==identity or (target,kind) in busy:
            return
        record=next((r for r in records if r["identity"]==target),None)
        if not record or not record["online"] or kind not in record["services"]:
            return
        busy.add((target,kind))
        user=username.get().strip() or None
        alias=ssh_aliases.get(target) if kind=='ssh' else None
        message.set("Checking direct route to "+record["name"]+"…")
        redraw()
        def work():
            try:
                result=connect_native(server,identity,token,target,kind,detect(),user,ssh_alias=alias)
                if result.get("reachable"):
                    text="Started "+kind.upper()+" client at "+result["address"]+":"+str(result["port"])+". Client handles authentication; check its session window."
                else:
                    text={"offline_or_unknown":"Host is offline or unregistered.","service_unavailable":"Service no longer advertised.","no_direct_route":"No reachable direct route. No relay was attempted."}.get(result.get("reason"),"Direct connection unavailable.")
            except FileNotFoundError:
                text="Matching local "+kind.upper()+" client not installed or not found."
            except Exception as exc:
                text="Could not launch "+kind.upper()+" ("+type(exc).__name__+")."
            event_queue.put(("action",target,kind,text))
        threading.Thread(target=work,daemon=True).start()
    def open_diagnostics(target):
        from commander.network_diagnostics import diagnose_service
        record=next((r for r in records if r["identity"]==target),None)
        if not current or not record or not record["online"] or target==identity:return
        available=[kind for kind in SERVICES if kind in record["services"]]
        if not available:return
        dialog=tk.Toplevel(root)
        dialog.title("Connection diagnostics — "+record["name"])
        dialog.geometry("670x485")
        dialog.minsize(560,410)
        dialog.transient(root)
        content=ttk.Frame(dialog,padding=16);content.pack(fill="both",expand=True)
        ttk.Label(content,text=record["name"],font=("Segoe UI",16,"bold")).pack(anchor="w")
        ttk.Label(content,text="Direct service test • no relay • no client launch").pack(anchor="w",pady=(0,10))
        controls=ttk.Frame(content);controls.pack(fill="x")
        ttk.Label(controls,text="Service").pack(side="left")
        selected=tk.StringVar(value=available[0])
        choice=ttk.Combobox(controls,textvariable=selected,values=available,state="readonly",width=10)
        choice.pack(side="left",padx=8)
        details=tk.StringVar(value="Select Run test to measure five TCP connections to one reachable advertised endpoint.")
        ttk.Label(content,textvariable=details,wraplength=610,justify="left").pack(fill="x",pady=12)
        grid=ttk.Treeview(content,columns=("sample","result","time"),show="headings",height=5)
        for col,label,width in (("sample","Sample",90),("result","Result",180),("time","TCP connect (ms)",170)):
            grid.heading(col,text=label);grid.column(col,width=width,stretch=True)
        grid.pack(fill="both",expand=True)
        ttk.Label(content,text="Throughput, UDP loss and RTT: not measured by TCP setup tests.",
                  wraplength=610,justify="left").pack(anchor="w",pady=(10,0))
        cancelled=threading.Event()
        responses=queue.Queue(maxsize=1)
        running=False
        def start():
            nonlocal running
            if running or stop.is_set():return
            if not current:
                details.set("Directory presence is stale. Refresh before testing.");return
            running=True
            button.configure(state="disabled");choice.configure(state="disabled")
            grid.delete(*grid.get_children())
            details.set("Measuring selected service (bounded test).")
            kind=selected.get()
            def work():
                try:
                    result=diagnose_service(server,identity,token,target,kind,detect(),
                                            cancel=lambda:cancelled.is_set() or stop.is_set())
                    responses.put(("ok",result))
                except Exception as exc:
                    responses.put(("error",type(exc).__name__))
            threading.Thread(target=work,daemon=True).start()
        button=ttk.Button(controls,text="Run test",command=start);button.pack(side="left",padx=8)
        def check_results():
            nonlocal running
            if cancelled.is_set():return
            try: tag,result=responses.get_nowait()
            except queue.Empty:
                dialog.after(150,check_results);return
            running=False
            button.configure(state="normal");choice.configure(state="readonly")
            if tag=="error":
                details.set("Diagnostic unavailable ("+result+"). No connection was launched.")
            elif result["reason"]=="measured":
                summary=result["summary"]
                spread=summary["spread_ms"] if summary["spread_ms"] is not None else "—"
                endpoint=("["+result["address"]+"]" if result["family"]=="IPv6" else result["address"])+":"+str(result["port"])
                details.set(f"Endpoint: {endpoint} • {result['family']} • {result['candidate_scope']}\n"
                            f"Directory lookup: {result['lookup_ms']} ms  |  TCP success: {summary['succeeded']}/{summary['attempted']} ({summary['success_percent']}%)\n"
                            f"TCP setup min/median/max: {summary['min_ms']} / {summary['median_ms']} / {summary['max_ms']} ms  |  Spread: {spread} ms")
                for idx,sample in enumerate(result["samples"],1):
                    grid.insert("","end",values=(idx,"Connected" if sample["reachable"] else "Failed",
                                sample["tcp_connect_ms"] if sample["reachable"] else "—"))
            else:
                reason={"offline_or_unknown":"Device no longer online or registered.",
                        "service_unavailable":"Service no longer advertised.",
                        "no_direct_route":"No reachable direct candidate in bounded test; no relay attempted."}[result["reason"]]
                count=len(result.get("selection_attempts",[]))
                details.set(f"{reason}\nDirectory lookup: {result['lookup_ms']} ms  |  Candidate attempts: {count}")
            dialog.after(150,check_results)
        def close_dialog():
            cancelled.set();dialog.destroy()
        dialog.protocol("WM_DELETE_WINDOW",close_dialog)
        dialog.after(150,check_results)
    def redraw():
        for child in table.winfo_children():child.destroy()
        for col,label in enumerate(("Host","Presence","Last seen","Remote technologies")):
            ttk.Label(table,text=label,font=("Segoe UI",10,"bold")).grid(row=0,column=col,sticky="w",padx=6,pady=8)
        if not records:
            ttk.Label(table,text="No devices reported yet." if current else "Waiting for directory.").grid(row=1,column=0,columnspan=4,sticky="w",padx=6,pady=8)
        for i,record in enumerate(sorted(records,key=lambda r:(-int(r["online"]),r["name"].casefold())),1):
            model=row_model(record,current)
            name=model["name"]+(" (this PC)" if record["identity"]==identity else "")
            ttk.Label(table,text=name,wraplength=180).grid(row=i,column=0,sticky="w",padx=6,pady=5)
            ttk.Label(table,text=("● "+model["state"]),style=model["state"]+".TLabel").grid(row=i,column=1,sticky="w",padx=6)
            ttk.Label(table,text=model["seen"],wraplength=160).grid(row=i,column=2,sticky="w",padx=6)
            icons=ttk.Frame(table);icons.grid(row=i,column=3,sticky="w",padx=6)
            if not model["icons"]:ttk.Label(icons,text="—").pack(side="left")
            for kind,enabled in model["icons"]:
                enabled=enabled and record["identity"]!=identity and (record["identity"],kind) not in busy
                ttk.Button(icons,text=LABELS[kind],style="Badge.TButton",width=7,state="normal" if enabled else "disabled",
                           command=lambda target=record["identity"],kind=kind:launch_device(target,kind)).pack(side="left",padx=2)
            if model["icons"] and record["identity"]!=identity:
                ttk.Button(icons,text="Diagnostics",state="normal" if current and record["online"] else "disabled",
                           command=lambda target=record["identity"]:open_diagnostics(target)).pack(side="left",padx=4)
    def worker():
        while not stop.is_set():
            refresh.wait(30)
            refresh.clear()
            if stop.is_set():break
            try:
                start=time.monotonic(); result=fetch_devices(server,identity,token)
                event_queue.put(("ok",result,round((time.monotonic()-start)*1000,1)))
            except Exception as exc:event_queue.put(("error",type(exc).__name__))
    def poll():
        nonlocal current,records
        changed=False
        while True:
            try:event=event_queue.get_nowait()
            except queue.Empty:break
            if event[0]=="ok":
                records=event[1];current=True
                count=sum(r["online"] for r in records)
                status.set(f"Directory online  •  {count}/{len(records)} hosts reporting  •  Refresh {event[2]} ms")
            elif event[0]=="error":
                current=False
                status.set("Directory unavailable  •  cached presence unknown")
            else:
                busy.discard((event[1],event[2]));message.set(event[3])
            changed=True
        if changed:redraw()
        root.after(200,poll)
    def close():
        stop.set();refresh.set();root.destroy()
    root.protocol("WM_DELETE_WINDOW",close)
    redraw()
    threading.Thread(target=worker,daemon=True).start()
    root.after(200,poll)
    root.mainloop()

if __name__=="__main__":
    import argparse,json,os
    from pathlib import Path
    p=argparse.ArgumentParser()
    default=(Path(os.environ["LOCALAPPDATA"])/"ConnectionCommander"/"private"/"agent.json" if os.name=="nt" and "LOCALAPPDATA" in os.environ else Path.home()/".connection-commander"/"agent.json")
    p.add_argument("--config",type=Path,default=default)
    args=p.parse_args()
    try:
        conf=json.loads(args.config.read_text(encoding="utf-8"))
        from commander.ha import BrokerPool
        broker=BrokerPool(conf["server"],conf["alternate_servers"]) if "alternate_servers" in conf else conf["server"]
        show(broker,conf["identity"],conf["token"],load_aliases(args.config))
    except (OSError,ValueError,KeyError):
        import tkinter as tk
        from tkinter import messagebox
        root=tk.Tk();root.withdraw()
        messagebox.showerror("Connection Commander","Device configuration unavailable. Enroll the computer first, or set --config to the existing private agent configuration.")
        root.destroy()

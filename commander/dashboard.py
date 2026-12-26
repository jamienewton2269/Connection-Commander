"""Local desktop inventory dashboard. Network refresh runs off the UI thread."""
import argparse
import queue
import threading
from pathlib import Path
from commander.inventory import connect, inventory, service
from commander.controller import connect_service
from commander.ru import prepare
from commander.refresh import run
from commander.diagnostics import Diagnostics
from commander.dependencies import discover, install_client, installer_command
from commander.broker import check as check_broker
from commander.profiles import load as load_profiles, save as save_profiles, validate

def display_rows(nodes, presence):
    return [(n["identity"],n["name"],n["ipv4"] or "",n["ipv6"] or "",
             presence.get(n["identity"],"Unknown"),
             ", ".join(s["name"] for s in n["services"])) for n in nodes]

def main():
    import tkinter as tk
    from tkinter import ttk, messagebox
    import webbrowser
    p=argparse.ArgumentParser()
    p.add_argument("--db",default="~/.connection-commander/inventory.sqlite")
    p.add_argument("--client",default="tailscale")
    p.add_argument("--socket")
    a=p.parse_args()
    dependencies=discover(a.client)
    if dependencies['client']: a.client=dependencies['client']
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
    controls=ttk.Frame(root)
    controls.pack(fill="x",padx=12,pady=8)
    protocol=tk.StringVar(value="ssh")
    port=tk.StringVar(value="22")
    protocol_box=ttk.Combobox(controls,textvariable=protocol,values=("ssh","rdp","ru"),state="readonly",width=8)
    protocol_box.pack(side="left")
    protocol_box.bind("<<ComboboxSelected>>",lambda event: port.set({"ssh":"22","rdp":"3389","ru":"5650"}[protocol.get()]))
    ttk.Entry(controls,textvariable=port,width=8).pack(side="left",padx=5)
    action_events=queue.Queue()
    action_worker=None
    installer_worker=None
    def save_profile():
        selected=tree.selection()
        if len(selected)!=1:
            status.set("Select one device first")
            return
        try:
            number=int(port.get())
            if not 1<=number<=65535: raise ValueError()
            db=connect(a.db)
            try: service(db,selected[0],protocol.get(),number)
            finally: db.close()
            redraw()
            status.set("Service profile saved")
        except Exception:
            status.set("Unable to save service profile")
    def connect_selected():
        nonlocal action_worker
        selected=tree.selection()
        if len(selected)!=1 or stop.is_set(): return
        if action_worker is not None and action_worker.is_alive(): return
        identity,name=selected[0],protocol.get()
        def work():
            db=None
            try:
                db=connect(a.db)
                result=prepare(db,identity) if name=="ru" else connect_service(db,identity,name)
                log.record("connection_ok" if result["reachable"] else "connection_failed")
                if name=="ru" and result["reachable"]:
                    action_events.put("Viewer direct connection: "+result["address"]+" port "+str(result["port"]))
                else:
                    action_events.put("Application started" if result["reachable"] else "Service unreachable")
            except Exception:
                log.record("connection_failed")
                action_events.put("Connection could not be started")
            finally:
                if db is not None: db.close()
        action_worker=threading.Thread(target=work,daemon=True)
        action_worker.start()
        status.set("Checking selected service...")
    ttk.Button(controls,text="Save profile",command=save_profile).pack(side="left",padx=5)
    ttk.Button(controls,text="Connect",command=connect_selected).pack(side="left",padx=5)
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
        while not action_events.empty(): status.set(action_events.get_nowait())
        root.after(500,poll)
    def close():
        stop.set()
        status.set("Stopping background refresh...")
        def finish():
            if worker.is_alive() or (action_worker is not None and action_worker.is_alive()) or (installer_worker is not None and installer_worker.is_alive()): root.after(100,finish)
            else:
                log.record("shutdown")
                log.close()
                root.destroy()
        finish()
    def setup():
        nonlocal installer_worker
        if stop.is_set() or (installer_worker is not None and installer_worker.is_alive()): return
        current=discover(a.client)
        summary="\n".join(name.upper()+": "+("Found" if value else "Not found") for name,value in current.items())
        if not current["client"]:
            try:
                installer_command()
            except RuntimeError:
                if messagebox.askyesno("Connection Commander setup",summary+"\n\nOpen the official Tailscale download page?"):
                    webbrowser.open("https://tailscale.com/download")
                return
            if not messagebox.askyesno("Install network client",summary+"\n\nInstall Tailscale using Windows Package Manager? This may require administrator approval."):
                return
            def install():
                try:
                    install_client()
                    if discover()["client"]:
                        action_events.put("Network client installed. Restart Commander to detect it.")
                    else:
                        action_events.put("Installation finished; client not detected. Restart and check setup.")
                except Exception:
                    action_events.put("Installation failed or cancelled. Open Setup to retry.")
            installer_worker=threading.Thread(target=install,daemon=True)
            installer_worker.start()
            status.set("Installing network client...")
        else:
            messagebox.showinfo("Connection Commander setup",summary+"\n\nClient enrollment is a separate step.")
    def brokers():
        profile_path=Path(a.db).expanduser().parent/"brokers.json"
        try:
            profiles=load_profiles(profile_path)
        except Exception:
            messagebox.showerror("Broker profiles","Unable to read saved profiles. Existing file preserved.")
            return
        dialog=tk.Toplevel(root)
        dialog.title("Broker profiles")
        dialog.transient(root)
        dialog.grab_set()
        listing=tk.Listbox(dialog,width=75,height=8,exportselection=False)
        listing.pack(fill="both",expand=True,padx=12,pady=8)
        name=tk.StringVar()
        url=tk.StringVar()
        for label,var in (("Profile name",name),("HTTPS broker URL",url)):
            ttk.Label(dialog,text=label).pack(anchor="w",padx=12)
            ttk.Entry(dialog,textvariable=var,width=65).pack(fill="x",padx=12,pady=4)
        ttk.Label(dialog,text="Example: https://commander.example.com").pack(anchor="w",padx=12)
        ttk.Label(dialog,text="Saving a profile does not change the active network.").pack(anchor="w",padx=12)
        def refresh_list():
            listing.delete(0,tk.END)
            for profile in profiles:
                listing.insert(tk.END,profile["name"]+" — "+profile["server"])
        def select_profile(event):
            selected=listing.curselection()
            if selected:
                profile=profiles[selected[0]]
                name.set(profile["name"])
                url.set(profile["server"])
        listing.bind("<<ListboxSelect>>",select_profile)
        def persist(candidate):
            try:
                save_profiles(profile_path,candidate)
            except Exception:
                messagebox.showerror("Broker profiles","Unable to save profiles.",parent=dialog)
                return False
            profiles[:]=candidate
            refresh_list()
            return True
        def add():
            try:
                profile=validate(name.get(),url.get())
            except ValueError as exc:
                messagebox.showerror("Invalid profile",str(exc),parent=dialog)
                return
            candidate=[p for p in profiles if p["name"].casefold()!=profile["name"].casefold()]
            if len(candidate)!=len(profiles) and not messagebox.askyesno("Replace profile","Replace the saved profile with this name?",parent=dialog):
                return
            if persist(candidate+[profile]):
                name.set("")
                url.set("")
        def remove():
            selected=listing.curselection()
            if selected and messagebox.askyesno("Remove profile","Remove this saved profile? Active network is unchanged.",parent=dialog):
                persist([p for i,p in enumerate(profiles) if i!=selected[0]])
        checking=queue.Queue()
        check_running=False
        def verify():
            nonlocal check_running
            if check_running: return
            try:
                profile=validate(name.get(),url.get())
            except ValueError as exc:
                messagebox.showerror("Invalid profile",str(exc),parent=dialog)
                return
            check_running=True
            verification.set("Checking HTTPS broker...")
            def work():
                try:
                    check_broker(profile["server"])
                    checking.put("Verified: "+profile["server"])
                except Exception as exc:
                    checking.put("Verification failed: "+type(exc).__name__)
            threading.Thread(target=work,daemon=True).start()
            def result():
                nonlocal check_running
                try:
                    verification.set(checking.get_nowait())
                    check_running=False
                except queue.Empty:
                    dialog.after(150,result)
            dialog.after(150,result)
        verification=tk.StringVar(value="")
        ttk.Label(dialog,textvariable=verification).pack(anchor="w",padx=12)
        buttons=ttk.Frame(dialog)
        buttons.pack(fill="x",padx=12,pady=10)
        ttk.Button(buttons,text="Save profile",command=add).pack(side="left")
        ttk.Button(buttons,text="Remove selected",command=remove).pack(side="left",padx=5)
        ttk.Button(buttons,text="Test server",command=verify).pack(side="left",padx=5)
        ttk.Button(buttons,text="Close",command=dialog.destroy).pack(side="right")
        refresh_list()
    ttk.Button(controls,text="Broker profiles",command=brokers).pack(side="right",padx=5)
    ttk.Button(controls,text="Setup / dependencies",command=setup).pack(side="right")
    if not dependencies["client"]: root.after(300,setup)
    root.protocol("WM_DELETE_WINDOW",close)
    redraw()
    worker.start()
    root.after(500,poll)
    root.mainloop()

if __name__=="__main__":
    main()

using System;
using System.IO;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Threading;

// Hosted disposable VM only. Read-only SCM query and one bounded sharing conflict.
public sealed class StartupFault {
    [StructLayout(LayoutKind.Sequential)]
    struct Status { public uint type, state, accepted, error, specific, checkpoint, hint, pid, flags; }
    [DllImport("advapi32.dll", CharSet=CharSet.Unicode)]
    static extern IntPtr OpenSCManager(string host,string db,uint access);
    [DllImport("advapi32.dll", CharSet=CharSet.Unicode)]
    static extern IntPtr OpenService(IntPtr mgr,string name,uint access);
    [DllImport("advapi32.dll")]
    static extern bool QueryServiceStatusEx(IntPtr service,int level,out Status s,int size,out int needed);
    [DllImport("advapi32.dll")]
    static extern bool CloseServiceHandle(IntPtr h);
    static Status Read(IntPtr svc) {
        Status s; int n;
        if(!QueryServiceStatusEx(svc,0,out s,Marshal.SizeOf(typeof(Status)),out n)) throw new IOException();
        return s;
    }
    public volatile string Result="WAITING";
    public volatile bool Cancel;
    public volatile bool Started;
    public volatile bool Matched;
    public void Begin(string image,string config,long size,string digest) {
        if(Environment.GetEnvironmentVariable("FIXTURE_HOST")!="github-hosted" ||
           Environment.GetEnvironmentVariable("GITHUB_REPOSITORY")!="buzzmean/veliq") throw new InvalidOperationException();
        var t=new Thread(new ThreadStart(delegate {
            IntPtr mgr=IntPtr.Zero,svc=IntPtr.Zero;
            try {
                mgr=OpenSCManager(null,null,1);
                svc=OpenService(mgr,"VELIQ",4);
                if(Read(svc).state!=4){Result="NO_BASE";return;}
                Started=true;
                var clock=Stopwatch.StartNew();
                while(!Cancel && clock.ElapsedMilliseconds<150000) {
                    if(new FileInfo(image).Length!=size){Thread.Sleep(3);continue;}
                    using(var guard=File.Open(config,FileMode.Open,FileAccess.Read,FileShare.None)) {
                        var first=Read(svc);
                        if(first.state!=1 || first.error!=0){Result="NOT_STOPPED";return;}
                        using(var hash=SHA256.Create())
                        using(var input=File.Open(image,FileMode.Open,FileAccess.Read,FileShare.ReadWrite|FileShare.Delete)) {
                            if(!String.Equals(BitConverter.ToString(hash.ComputeHash(input)).Replace("-",""),digest,StringComparison.OrdinalIgnoreCase)){
                                Result="WRONG_BINARY";return;
                            }
                        }
                        Matched=true;
                        var hold=Stopwatch.StartNew();
                        while(!Cancel && hold.ElapsedMilliseconds<8000) {
                            var s=Read(svc);
                            if(s.state==1 && s.error!=0){Result="STOPPED_"+s.error;return;}
                            if(s.state==4){Result="UNEXPECTED_RUNNING";return;}
                            Thread.Sleep(2);
                        }
                        Result="NO_START_FAILURE";return;
                    }
                }
                Result="NO_REPLACEMENT";
            } catch(Exception e){ Result=e.GetType().Name; }
            finally {if(svc!=IntPtr.Zero)CloseServiceHandle(svc);if(mgr!=IntPtr.Zero)CloseServiceHandle(mgr);}
        }));
        t.IsBackground=true;
        t.Start();
    }
}

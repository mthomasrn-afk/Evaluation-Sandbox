// Narrow launch adapter for the fixed native witness; no service or authority layer.
using System;
using System.Text;
using System.Runtime.InteropServices;
using System.ComponentModel;
class NativeLaunch {
 [StructLayout(LayoutKind.Sequential)] struct Cap {public IntPtr Sid, Caps; public uint Count, Reserved;}
 [StructLayout(LayoutKind.Sequential,CharSet=CharSet.Unicode)] struct SI {
  public uint cb; public IntPtr reserved,desktop,title;
  public uint x,y,xsize,ysize,xchars,ychars,fill,flags;
  public ushort show,extra; public IntPtr extradata, input,output,error;
 }
 [StructLayout(LayoutKind.Sequential)] struct SX {public SI si; public IntPtr attrs;}
 [StructLayout(LayoutKind.Sequential)] struct PI {public IntPtr process,thread; public uint pid,tid;}
 [StructLayout(LayoutKind.Sequential)] struct Basic {
  public long perProcess,perJob; public uint flags; public UIntPtr min,max; public uint count; public UIntPtr affinity; public uint priority,scheduling;
 }
 [StructLayout(LayoutKind.Sequential)] struct Cpu {public uint flags, rate;}
 [StructLayout(LayoutKind.Sequential)] struct IO {public ulong r,w,o,rb,wb,ob;}
 [StructLayout(LayoutKind.Sequential)] struct Extended {public Basic basic; public IO io; public UIntPtr processMemory,jobMemory,peakProcess,peakJob;}
 [DllImport("userenv.dll",CharSet=CharSet.Unicode)] static extern int CreateAppContainerProfile(string name,string display,string description,IntPtr caps,uint count,out IntPtr sid);
 [DllImport("userenv.dll",CharSet=CharSet.Unicode)] static extern int DeleteAppContainerProfile(string name);
 [DllImport("advapi32.dll")] static extern IntPtr FreeSid(IntPtr sid);
 [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern bool ConvertSidToStringSid(IntPtr sid,out IntPtr text);
 [DllImport("kernel32.dll")] static extern IntPtr LocalFree(IntPtr p);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool InitializeProcThreadAttributeList(IntPtr p,int count,int flags,ref IntPtr size);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool UpdateProcThreadAttribute(IntPtr list,uint flags,IntPtr attr,IntPtr value,IntPtr size,IntPtr prev,IntPtr ret);
 [DllImport("kernel32.dll")] static extern void DeleteProcThreadAttributeList(IntPtr p);
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern bool CreateProcessW(string app,StringBuilder line,IntPtr psa,IntPtr tsa,bool inherit,uint flags,IntPtr env,string cwd,ref SX si,out PI pi);
 [DllImport("kernel32.dll",SetLastError=true)] static extern IntPtr CreateJobObject(IntPtr security,IntPtr name);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool SetInformationJobObject(IntPtr job,int kind,ref Extended info,uint size);
 [DllImport("kernel32.dll",EntryPoint="SetInformationJobObject",SetLastError=true)] static extern bool SetCpu(IntPtr job,int kind,ref Cpu info,uint size);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool AssignProcessToJobObject(IntPtr job,IntPtr process);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool IsProcessInJob(IntPtr process,IntPtr job,out bool value);
 [DllImport("kernel32.dll",SetLastError=true)] static extern uint ResumeThread(IntPtr thread);
 [DllImport("kernel32.dll",SetLastError=true)] static extern uint WaitForSingleObject(IntPtr h,uint ms);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool GetExitCodeProcess(IntPtr h,out uint code);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool TerminateProcess(IntPtr h,uint code);
 [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
 [DllImport("advapi32.dll",SetLastError=true)] static extern bool OpenProcessToken(IntPtr h,uint access,out IntPtr token);
 [DllImport("advapi32.dll",EntryPoint="GetTokenInformation",SetLastError=true)] static extern bool GetTokenBuffer(IntPtr token,int cls,IntPtr data,uint len,out uint actual);
 [DllImport("advapi32.dll",SetLastError=true)] static extern bool GetTokenInformation(IntPtr token,int cls,out int data,uint len,out uint actual);
 static void Check(bool ok,string what){if(!ok){int n=Marshal.GetLastWin32Error();throw new Win32Exception(n,what+" win32="+n+" "+new Win32Exception(n).Message);}}
 static string Q(string s){if(s.Contains("\"")||s.EndsWith("\\"))throw new ArgumentException("invalid argument");return "\""+s+"\"";}
 static void Acl(string path,string grant) {
  var si=new System.Diagnostics.ProcessStartInfo(Environment.SystemDirectory+"\\icacls.exe",Q(path)+" "+grant);
  si.UseShellExecute=false; si.CreateNoWindow=true; si.RedirectStandardOutput=true;si.RedirectStandardError=true;
  using(var p=System.Diagnostics.Process.Start(si)){string o=p.StandardOutput.ReadToEnd();string e=p.StandardError.ReadToEnd();p.WaitForExit();if(p.ExitCode!=0)throw new Exception("ACL failed "+o+e);}
 }
 static int Main(string[] a){
  if(a.Length!=3)return 2;
  string runtime=System.IO.Path.GetFullPath(a[0]),work=System.IO.Path.GetFullPath(a[1]),sentinel=System.IO.Path.GetFullPath(a[2]);
  string name="FactoryCopier"+Guid.NewGuid().ToString("N");
  IntPtr sid=IntPtr.Zero,job=IntPtr.Zero,attrs=IntPtr.Zero,env=IntPtr.Zero,capData=IntPtr.Zero;PI pi=new PI();bool init=false,started=false,profile=false;
  try{
   int hr=CreateAppContainerProfile(name,name,"Fixed public template witness",IntPtr.Zero,0,out sid);Marshal.ThrowExceptionForHR(hr);profile=true;
   IntPtr sidText;Check(ConvertSidToStringSid(sid,out sidText),"sid");string s=Marshal.PtrToStringUni(sidText);LocalFree(sidText);
   // Non-inheriting traversal/read on campaign-owned parents for Win32 normalized paths.
   Acl(System.IO.Directory.GetParent(runtime).FullName,"/grant *"+s+":(RX)");
   Acl(System.IO.Directory.GetParent(work).FullName,"/grant *"+s+":(RX)");
   Acl(runtime,"/grant *"+s+":(OI)(CI)(RX) /T");
   Acl(work,"/grant *"+s+":(OI)(CI)(M)");
   Acl(work,"/setintegritylevel (OI)(CI)L");
   IntPtr size=IntPtr.Zero;InitializeProcThreadAttributeList(IntPtr.Zero,1,0,ref size);
   attrs=Marshal.AllocHGlobal(size);Check(InitializeProcThreadAttributeList(attrs,1,0,ref size),"attribute init");init=true;
   Cap caps=new Cap();caps.Sid=sid; capData=Marshal.AllocHGlobal(Marshal.SizeOf(typeof(Cap)));Marshal.StructureToPtr(caps,capData,false);
   Check(UpdateProcThreadAttribute(attrs,0,new IntPtr(0x20009),capData,new IntPtr(Marshal.SizeOf(typeof(Cap))),IntPtr.Zero,IntPtr.Zero),"security capabilities");
   job=CreateJobObject(IntPtr.Zero,IntPtr.Zero);Check(job!=IntPtr.Zero,"create job");
   Extended lim=new Extended();lim.basic.flags=0x2000|0x200|0x8;lim.basic.count=24;lim.jobMemory=new UIntPtr(192u*1024*1024);
   Check(SetInformationJobObject(job,9,ref lim,(uint)Marshal.SizeOf(typeof(Extended))),"configure job");
   Cpu cpu=new Cpu();cpu.flags=5;cpu.rate=(uint)Math.Max(1,10000/Environment.ProcessorCount);
   Check(SetCpu(job,15,ref cpu,(uint)Marshal.SizeOf(typeof(Cpu))),"configure CPU job");
   Console.WriteLine("NATIVE_JOB_CONFIG memory=201326592 processes=24 cpu_rate="+cpu.rate);
   string exe=runtime+"\\python.exe", script=runtime+"\\native_worker.py";
   SX si=new SX();si.si.cb=(uint)Marshal.SizeOf(typeof(SX));si.attrs=attrs;
   string win=Environment.GetFolderPath(Environment.SpecialFolder.Windows);
   // The AppContainer launcher needs the user's real profile roots to construct
   // its package environment. Do not inherit the runner's other variables.
   string local=Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
   string roaming=Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
   string userProfile=Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
   if(String.IsNullOrEmpty(local)||String.IsNullOrEmpty(userProfile))throw new Exception("Native profile roots unavailable");
   env=Marshal.StringToHGlobalUni("APPDATA="+roaming+"\0HOME="+work+"\0LOCALAPPDATA="+local+"\0PATH="+runtime+";"+Environment.SystemDirectory+"\0SystemRoot="+win+"\0TEMP="+work+"\0TMP="+work+"\0USERPROFILE="+userProfile+"\0WINDIR="+win+"\0\0");
   Check(CreateProcessW(exe,new StringBuilder(Q(exe)+" -IB "+Q(script)+" "+Q(work)+" "+Q(sentinel)),IntPtr.Zero,IntPtr.Zero,false,0x80000|0x400|0x4|0x8000000,env,work,ref si,out pi),"create suspended AppContainer");
   IntPtr token;Check(OpenProcessToken(pi.process,8,out token),"read process token");
   try {int yes;uint actual;Check(GetTokenInformation(token,29,out yes,4,out actual)&&yes==1,"require AppContainer token");
    GetTokenBuffer(token,30,IntPtr.Zero,0,out actual);
    if(actual<4||actual>65536)throw new Exception("invalid capability length");
    IntPtr buf=Marshal.AllocHGlobal((int)actual);
    try {Check(GetTokenBuffer(token,30,buf,actual,out actual),"read capability SIDs");
     if(Marshal.ReadInt32(buf)!=0)throw new Exception("unexpected token capabilities");
    } finally {Marshal.FreeHGlobal(buf);}
    Console.WriteLine("NATIVE_APP_CONTAINER_TOKEN capabilities=0");
   } finally {CloseHandle(token);}
   Check(AssignProcessToJobObject(job,pi.process),"attach resource job");bool isIn;Check(IsProcessInJob(pi.process,job,out isIn)&&isIn,"validate resource job");
   Check(ResumeThread(pi.thread)!=0xffffffff,"resume");started=true;
   uint wait=WaitForSingleObject(pi.process,35000);
   if(wait==258){Console.Error.WriteLine("TIMEOUT");return 124;}Check(wait==0,"wait");
   uint code;Check(GetExitCodeProcess(pi.process,out code),"worker exit");return (int)code;
  } catch(Exception e){Console.Error.WriteLine(e.ToString());return 125;}
  finally {
   if(pi.process!=IntPtr.Zero&&!started)TerminateProcess(pi.process,125);
   if(job!=IntPtr.Zero)CloseHandle(job);
   if(pi.thread!=IntPtr.Zero)CloseHandle(pi.thread);
   if(pi.process!=IntPtr.Zero){WaitForSingleObject(pi.process,3000);CloseHandle(pi.process);}
   if(init)DeleteProcThreadAttributeList(attrs);if(attrs!=IntPtr.Zero)Marshal.FreeHGlobal(attrs);
   if(env!=IntPtr.Zero)Marshal.FreeHGlobal(env);
   if(capData!=IntPtr.Zero)Marshal.FreeHGlobal(capData);
   if(profile&&DeleteAppContainerProfile(name)<0)Console.Error.WriteLine("PROFILE_CLEANUP_INCOMPLETE");
   if(sid!=IntPtr.Zero)FreeSid(sid);
  }
 }
}

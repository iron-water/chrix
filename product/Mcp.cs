// SPDX-License-Identifier: GPL-2.0-or-later
using System.Text;
using System.Text.Json;
using System.Collections.Concurrent;
namespace Chrix.Product;
internal static class Mcp
{
    sealed record Grant(string Name,string Id); // A session retains an identity, not a cached set of launch grants.
    static object Tool(string name,string description,params string[] args){return new{name,description,inputSchema=new{type="object",properties=args.ToDictionary(k=>k,_=>(object)new{type="string"}),required=args,additionalProperties=false}};}
    static object[] Tools()=>[Tool("environments_list","List local Chrix environments."),Tool("guest_exec","Run a command in this running local Linux environment (trusted-user interface, bounded output).","environment","command"),Tool("guest_read","Read one regular guest file, up to 64 KiB, as base64.","environment","path"),Tool("guest_create_file","Create a new guest file (no overwrite), up to 64 KiB of base64.","environment","path","base64"),Tool("checkpoint","Cold disk checkpoint of a stopped environment.","environment","label")];
    static string Arg(JsonElement args,string key)=>args.GetProperty(key).GetString()??throw new InvalidDataException("missing "+key);
    static object Call(JsonElement p,Grant? scope,CancellationToken cancel){var name=Arg(p,"name");p.TryGetProperty("arguments",out var a);object val;bool bad=false;cancel.ThrowIfCancellationRequested();
        if(name=="environments_list")val=scope==null?Workspace.List():new[]{Workspace.Get(scope.Name,scope.Id).Name};else{
            string n=Workspace.Name(Arg(a,"environment"));if(scope==null||n!=scope.Name)throw new UnauthorizedAccessException("not granted to this MCP session");
            if(name=="checkpoint")val=Workspace.Checkpoint(n,Arg(a,"label"),scope.Id);
            else{Operation op=name switch{"guest_exec"=>new("exec",Arg(a,"command"),Timeout:120),"guest_read"=>new("get",Arg(a,"path")),"guest_create_file"=>new("put",Arg(a,"path"),Arg(a,"base64")),_=>throw new ArgumentException("unknown tool")};var rr=Workspace.Call(n,op,cancel,scope.Id);bad=rr.Exit!=0;val=name=="guest_exec"?new{exit=rr.Exit,output=Encoding.UTF8.GetString(Convert.FromBase64String(rr.Base64))}:rr;}}
        return new{content=new[]{new{type="text",text=JsonSerializer.Serialize(val)}},isError=bad};}
    static readonly object outputLock=new();static void Write(object v){lock(outputLock)Console.WriteLine(JsonSerializer.Serialize(v));}
    internal static int Run(string? name){Grant? scope=name==null?null:new(name,Workspace.Get(name).Id);using var stream=Console.OpenStandardInput();var b=new List<byte>(4096);var active=new Dictionary<string,CancellationTokenSource>();var tasks=new List<Task>();for(;;){int c=stream.ReadByte();if(c<0){Task.WaitAll(tasks.ToArray());return b.Count==0?0:2;}if(c!=10){if(c!=13)b.Add((byte)c);if(b.Count>128*1024)return 2;continue;}if(b.Count==0)continue;
        JsonElement? id=null;try{using var j=JsonDocument.Parse(b.ToArray());var root=j.RootElement;if(root.GetProperty("jsonrpc").GetString()!="2.0")throw new JsonException("JSON-RPC 2.0 required");string method=Arg(root,"method");root.TryGetProperty("params",out var p);if(!root.TryGetProperty("id",out var i)){if(method=="notifications/cancelled"&&p.TryGetProperty("requestId",out var requested)){lock(active)if(active.TryGetValue(requested.GetRawText(),out var old))old.Cancel();}continue;}if(i.ValueKind is not (JsonValueKind.Number or JsonValueKind.String))throw new JsonException("invalid id");id=i.Clone();
            if(method=="tools/call"){var key=i.GetRawText();var target=p.Clone();var ident=i.Clone();var source=new CancellationTokenSource();lock(active){if(active.Count>=8||!active.TryAdd(key,source)){source.Dispose();throw new ArgumentException("busy or duplicate request id");}}tasks.RemoveAll(t=>t.IsCompleted);tasks.Add(Task.Run(()=>{try{var result=Call(target,scope,source.Token);Write(new{jsonrpc="2.0",id=ident,result});}catch(Exception ex){Write(new{jsonrpc="2.0",id=ident,error=new{code=ex is OperationCanceledException?-32800:-32602,message=ex.GetBaseException().Message}});}finally{lock(active){active.Remove(key);source.Dispose();}}}));continue;}
            object result=method switch{"initialize"=>new{protocolVersion="2025-06-18",capabilities=new{tools=new{}},serverInfo=new{name="chrix",version="0.1-dev"}},"ping"=>new{},"tools/list"=>new{tools=scope==null?Tools()[..1]:Tools()},_=>throw new NotSupportedException("unknown method")};Write(new{jsonrpc="2.0",id,result});}
        catch(Exception ex){Write(new{jsonrpc="2.0",id,error=new{code=ex is NotSupportedException?-32601:ex is JsonException?-32700:-32602,message=ex.GetBaseException().Message}});}finally{b.Clear();}}}
}

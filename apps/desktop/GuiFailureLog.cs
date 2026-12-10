using System.Text.Json;
namespace Veliq.Desktop;
public partial class MainWindow {
 void InitializeGuiFailureLog(){
  model.GuiFailureReported+=failure=>{
   // No exception message, stack, IPC payload or recovery configuration. Safe
   // for the owner to share; writing failure cannot break GUI availability.
   try{
    var directory=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"VELIQ");
    Directory.CreateDirectory(directory);
    var path=Path.Combine(directory,"gui-failure.json");var temp=path+".tmp";
    File.WriteAllText(temp,JsonSerializer.Serialize(failure,WireJson.Options));File.Move(temp,path,true);
    if(failure.Phase.StartsWith("gamecatalog.apply.",StringComparison.Ordinal)){
     var journal=Path.Combine(directory,"gui-route.jsonl");
     if(File.Exists(journal)&&new FileInfo(journal).Length>256*1024)File.Move(journal,journal+".1",true);
     File.AppendAllText(journal,JsonSerializer.Serialize(failure,WireJson.Options)+Environment.NewLine);
    }
   }catch(IOException){}catch(UnauthorizedAccessException){}
  };
 }
}

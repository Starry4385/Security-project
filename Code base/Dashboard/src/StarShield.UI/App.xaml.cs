using System.Windows;
using StarShield.Core;

namespace StarShield.UI;

public partial class App : Application
{





    public static StarShieldBackend Backend => BackendHost.Current;

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        BackendHost.Current = new StarShieldBackend();
        BackendHost.Current.Start();
    }

    protected override void OnExit(ExitEventArgs e)
    {
        Backend?.Dispose();
        base.OnExit(e);
    }
}

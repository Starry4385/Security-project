using System.Windows;
using System.Windows.Input;
using StarShield.Core;
using StarShield.Core.Scanning;

namespace StarShield.UI;

public partial class SettingsWindow : Window
{
    public ScanEngineMode SelectedEngine { get; private set; }

    public SettingsWindow()
    {
        InitializeComponent();
        SelectedEngine = BackendHost.Current.Config.ScanEngine;
        switch (SelectedEngine)
        {
            case ScanEngineMode.Local:
                LocalEngineOption.IsChecked = true;
                break;
            case ScanEngineMode.WindowsDefender:
                DefenderEngineOption.IsChecked = true;
                break;
            default:
                BothEnginesOption.IsChecked = true;
                break;
        }
    }

    private void DragDialog(object sender, MouseButtonEventArgs e)
    {
        if (e.LeftButton == MouseButtonState.Pressed)
            DragMove();
    }

    private void ApplySettings(object sender, RoutedEventArgs e)
    {
        SelectedEngine = LocalEngineOption.IsChecked == true
            ? ScanEngineMode.Local
            : DefenderEngineOption.IsChecked == true
                ? ScanEngineMode.WindowsDefender
                : ScanEngineMode.Both;

        BackendHost.Current.Config.ScanEngine = SelectedEngine;
        DialogResult = true;
    }

    private void CancelSettings(object sender, RoutedEventArgs e) => DialogResult = false;
}

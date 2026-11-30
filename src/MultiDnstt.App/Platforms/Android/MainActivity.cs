using Android.App;
using Android.Content;
using Android.Content.PM;
using Android.OS;
using Microsoft.Maui;
using Microsoft.Maui.ApplicationModel;

namespace MultiDnstt.App;

[Activity(
    Theme = "@style/Maui.SplashTheme",
    MainLauncher = true,
    LaunchMode = LaunchMode.SingleTop,
    ConfigurationChanges = ConfigChanges.ScreenSize | ConfigChanges.Orientation | ConfigChanges.UiMode |
                          ConfigChanges.ScreenLayout | ConfigChanges.SmallestScreenSize | ConfigChanges.Density)]
public sealed class MainActivity : MauiAppCompatActivity
{
    private const int VpnConsentRequestCode = 4107;
    private static TaskCompletionSource<bool>? _vpnConsent;

    public static Task<bool> RequestVpnConsentAsync(Intent intent)
    {
        var completion = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        _vpnConsent = completion;
        var activity = Platform.CurrentActivity
            ?? throw new InvalidOperationException("The Android activity is unavailable for VPN consent.");
        activity.StartActivityForResult(intent, VpnConsentRequestCode);
        return completion.Task;
    }

    protected override void OnActivityResult(int requestCode, Result resultCode, Intent? data)
    {
        base.OnActivityResult(requestCode, resultCode, data);
        if (requestCode != VpnConsentRequestCode)
        {
            return;
        }

        _vpnConsent?.TrySetResult(resultCode == Result.Ok);
        _vpnConsent = null;
    }
}

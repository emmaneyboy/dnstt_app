using System.Globalization;
using Android.Net;
using Android.OS;
using MultiDnstt.App.Platforms.Android;
using Microsoft.Maui.Controls.Shapes;
using Microsoft.Maui.ApplicationModel;

namespace MultiDnstt.App;

public sealed class MainPage : ContentPage
{
    private readonly Entry _domain = Field("DNSTT domain", "t.example.com");
    private readonly Entry _resolver = Field("UDP DNS resolver", "8.8.8.8:53");
    private readonly Entry _dnsUpstream = Field("DNS-over-TCP server IP", "1.1.1.1");
    private readonly Entry _publicKey = Field("DNSTT server public key (64 hex digits)", "");
    private readonly Entry _username = Field("SSH username", "");
    private readonly Entry _password = Field("SSH password", "");
    private readonly Entry _fingerprint = Field("SSH SHA-256 host-key fingerprint", "SHA256:");
    private readonly Entry _cloneCount = Field("Independent clones (1–64)", "8", Keyboard.Numeric);
    private readonly Label _state = new()
    {
        Text = "Disconnected",
        TextColor = Color.FromArgb("#F5C96B"),
        FontSize = 17,
        FontAttributes = FontAttributes.Bold,
    };
    private readonly Label _log = new()
    {
        Text = "Ready. Android device traffic is not routed until the VPN is connected.",
        TextColor = Color.FromArgb("#B6C0D0"),
        FontSize = 12,
        LineBreakMode = LineBreakMode.WordWrap,
    };
    private readonly Button _connect = new()
    {
        Text = "Connect VPN",
        BackgroundColor = Color.FromArgb("#58D6B0"),
        TextColor = Color.FromArgb("#10141D"),
        CornerRadius = 12,
        FontAttributes = FontAttributes.Bold,
        HeightRequest = 52,
    };
    private bool _vpnActive;
    private bool _busy;

    public MainPage()
    {
        Title = "MultiDnstt";
        BackgroundColor = Color.FromArgb("#10141D");
        _password.IsPassword = true;
        _connect.Clicked += ConnectClicked;
        TunnelVpnService.LogMessage += AddLog;
        TunnelVpnService.StateChanged += UpdateVpnState;

        var heading = new Label
        {
            Text = "MultiDnstt",
            FontSize = 29,
            FontAttributes = FontAttributes.Bold,
            TextColor = Colors.White,
        };
        var subheading = new Label
        {
            Text = "Full-device DNSTT + SSH VPN",
            FontSize = 14,
            TextColor = Color.FromArgb("#AAB5C6"),
        };
        var statusPanel = Panel(new VerticalStackLayout
        {
            Spacing = 8,
            Children =
            {
                new Label { Text = "CONNECTION", FontSize = 11, TextColor = Color.FromArgb("#AAB5C6") },
                _state,
                new Label
                {
                    Text = "TCP through SSH/SOCKS · DNS UDP via DNS-over-TCP · other UDP blocked",
                    FontSize = 12,
                    TextColor = Color.FromArgb("#B6C0D0"),
                },
                new Label
                {
                    Text = "Only the configured DNSTT resolver IP is excluded from the VPN to prevent a routing loop.",
                    FontSize = 12,
                    TextColor = Color.FromArgb("#B6C0D0"),
                },
            },
        });

        var form = new VerticalStackLayout
        {
            Spacing = 12,
            Children = { _domain, _resolver, _dnsUpstream, _publicKey, _username, _password, _fingerprint, _cloneCount, _connect },
        };
        var logPanel = Panel(new VerticalStackLayout
        {
            Spacing = 8,
            Children =
            {
                new Label { Text = "ACTIVITY", FontSize = 11, TextColor = Color.FromArgb("#AAB5C6") },
                _log,
            },
        });

        Content = new ScrollView
        {
            Content = new VerticalStackLayout
            {
                Padding = new Thickness(20, 32),
                Spacing = 16,
                Children = { heading, subheading, statusPanel, form, logPanel },
            },
        };
    }

    protected override async void OnAppearing()
    {
        base.OnAppearing();
        if (TunnelVpnService.IsActive)
        {
            _vpnActive = true;
            _state.Text = "VPN connected";
            _connect.Text = "Disconnect";
        }
        _domain.Text = Preferences.Default.Get(nameof(_domain), _domain.Text);
        _resolver.Text = Preferences.Default.Get(nameof(_resolver), _resolver.Text);
        _dnsUpstream.Text = Preferences.Default.Get(nameof(_dnsUpstream), _dnsUpstream.Text);
        _publicKey.Text = Preferences.Default.Get(nameof(_publicKey), _publicKey.Text);
        _username.Text = Preferences.Default.Get(nameof(_username), _username.Text);
        _fingerprint.Text = Preferences.Default.Get(nameof(_fingerprint), _fingerprint.Text);
        _cloneCount.Text = Preferences.Default.Get(nameof(_cloneCount), _cloneCount.Text);
        try
        {
            _password.Text = await SecureStorage.Default.GetAsync("ssh-password") ?? "";
        }
        catch (Exception ex)
        {
            AddLog($"Secure storage unavailable: {ex.Message}");
        }
    }

    private async void ConnectClicked(object? sender, EventArgs e)
    {
        if (_busy)
        {
            return;
        }

        _busy = true;
        _connect.IsEnabled = false;
        try
        {
            if (_vpnActive)
            {
                await TunnelVpnService.StopVpnAsync();
                _vpnActive = false;
                _state.Text = "Disconnected";
                _connect.Text = "Connect VPN";
                AddLog("VPN, DNSTT processes, SSH sessions, and listeners stopped.");
                return;
            }

            var profile = new TunnelProfile(
                _domain.Text?.Trim() ?? "",
                _resolver.Text?.Trim() ?? "",
                _dnsUpstream.Text?.Trim() ?? "",
                _publicKey.Text?.Trim() ?? "",
                _username.Text?.Trim() ?? "",
                _password.Text ?? "",
                _fingerprint.Text?.Trim() ?? "",
                int.TryParse(_cloneCount.Text, NumberStyles.None, CultureInfo.InvariantCulture, out var count) ? count : 0);
            var errors = profile.Validate();
            if (errors.Count != 0)
            {
                await DisplayAlertAsync("Check configuration", string.Join(System.Environment.NewLine, errors), "OK");
                return;
            }

            Preferences.Default.Set(nameof(_domain), profile.Domain);
            Preferences.Default.Set(nameof(_resolver), profile.Resolver);
            Preferences.Default.Set(nameof(_dnsUpstream), profile.DnsUpstream);
            Preferences.Default.Set(nameof(_publicKey), profile.PublicKey);
            Preferences.Default.Set(nameof(_username), profile.Username);
            Preferences.Default.Set(nameof(_fingerprint), profile.HostKeyFingerprint);
            Preferences.Default.Set(nameof(_cloneCount), profile.CloneCount.ToString(CultureInfo.InvariantCulture));
            await SecureStorage.Default.SetAsync("ssh-password", profile.Password);

            if (Build.VERSION.SdkInt < BuildVersionCodes.Tiramisu)
            {
                throw new PlatformNotSupportedException(
                    "Full-device VPN requires Android 13 or later for resolver-route exclusion.");
            }

            var consentIntent = VpnService.Prepare(Platform.AppContext);
            if (consentIntent is not null &&
                !await MainActivity.RequestVpnConsentAsync(consentIntent))
            {
                _state.Text = "VPN permission denied";
                AddLog("Android VPN consent was denied.");
                return;
            }

            _state.Text = "Starting VPN data plane…";
            AddLog($"Starting {profile.CloneCount} independent DNSTT and SSH sessions.");
            var readyClones = await TunnelVpnService.StartVpnAsync(profile);
            _vpnActive = true;
            _state.Text = $"VPN connected · {readyClones}/{profile.CloneCount} SSH clones ready";
            _connect.Text = "Disconnect";
            AddLog("Full-device VPN data plane is running. Non-DNS UDP is rejected.");
        }
        catch (Exception ex)
        {
            _state.Text = "Connection failed";
            AddLog(ex.Message);
            _vpnActive = false;
            _connect.Text = "Connect VPN";
        }
        finally
        {
            _busy = false;
            _connect.IsEnabled = true;
        }
    }

    private void AddLog(string message)
    {
        MainThread.BeginInvokeOnMainThread(() =>
        {
            var line = $"{DateTime.Now:HH:mm:ss}  {message}";
            _log.Text = string.IsNullOrEmpty(_log.Text) ? line : $"{line}{System.Environment.NewLine}{_log.Text}";
        });
    }

    private void UpdateVpnState(string state)
    {
        MainThread.BeginInvokeOnMainThread(() =>
        {
            _state.Text = state;
            if (state == "Disconnected" || state == "Connection failed")
            {
                _vpnActive = false;
                _connect.Text = "Connect VPN";
            }
            else if (state == "VPN connected")
            {
                _vpnActive = true;
                _connect.Text = "Disconnect";
            }
        });
    }

    private static Entry Field(string placeholder, string value, Keyboard? keyboard = null) => new()
    {
        Placeholder = placeholder,
        Text = value,
        Keyboard = keyboard ?? Keyboard.Default,
        TextColor = Colors.White,
        PlaceholderColor = Color.FromArgb("#8390A4"),
        BackgroundColor = Color.FromArgb("#1B2230"),
        HeightRequest = 48,
    };

    private static Border Panel(View content) => new()
    {
        Content = content,
        Padding = 16,
        Stroke = Color.FromArgb("#30394A"),
        StrokeThickness = 1,
        BackgroundColor = Color.FromArgb("#1B2230"),
        StrokeShape = new RoundRectangle { CornerRadius = 14 },
    };
}

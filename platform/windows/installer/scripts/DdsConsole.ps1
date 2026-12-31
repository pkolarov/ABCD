<#
.SYNOPSIS
    DDS Onboarding Wizard — guides the operator through one of three flows
    after install:

      A. Start a new domain (founding admin)
      B. Join an existing domain (drag/drop a *.dds provision bundle)
      C. Enroll this Windows account on a domain that's already provisioned

.DESCRIPTION
    Single-window WPF wizard rendered from PowerShell. Wraps existing
    components rather than reimplementing them:

      Branch A → Bootstrap-DdsDomain.ps1
      Branch B → dds-node provision <bundle>  +  Enroll-DdsDevice.ps1
      Branch C → dds-enroll-user.exe (non-interactive FIDO2 ceremony)

    State on launch is probed via Get-DdsOnboardingState.ps1 so the Welcome
    page highlights the recommended branch. The user can always override.

    Self-elevates on launch.

.PARAMETER Mode
    Pre-pick a wizard branch:
      Auto       — Default. Pick branch from state probe.
      NewDomain  — Branch A.
      JoinDomain — Branch B (use -BundlePath to pre-load the bundle).
      EnrollUser — Branch C.
      Health     — Skip onboarding, show service status.

.PARAMETER BundlePath
    Path to a *.dds provision bundle. Set automatically by the .dds file
    association so double-clicking a bundle opens this wizard already
    pointed at Branch B's first page.

.PARAMETER InstallRoot
    DDS install dir. Defaults to "C:\Program Files\DDS".

.PARAMETER DataRoot
    DDS data dir. Defaults to "C:\ProgramData\DDS".
#>
[CmdletBinding()]
param(
    [ValidateSet('Auto','NewDomain','JoinDomain','EnrollUser','Health','UsersPolicy')]
    [string]$Mode        = 'Auto',
    [string]$BundlePath  = '',
    [string]$InstallRoot = "C:\Program Files\DDS",
    [string]$DataRoot    = "C:\ProgramData\DDS",
    # SID of the person who started the console, passed on by the elevation
    # below: UAC may continue as another account.
    [ValidatePattern('^(S-1-[0-9-]+)?$')]
    [string]$ForUser     = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# ── Transcript so a crash before ShowDialog leaves a forensic trail ──
$logPath = Join-Path $env:TEMP ("dds-console-{0:yyyyMMdd-HHmmss}.log" -f (Get-Date))
try { Start-Transcript -Path $logPath -Force | Out-Null } catch { }

trap {
    $msg = "DdsConsole.ps1 crashed:`r`n`r`n$($_.Exception.Message)"
    if ($_.InvocationInfo) {
        $msg += "`r`n`r`nat $($_.InvocationInfo.ScriptName):$($_.InvocationInfo.ScriptLineNumber)"
        $msg += "`r`n  $($_.InvocationInfo.Line.Trim())"
    }
    $msg += "`r`n`r`nTranscript: $logPath"
    try {
        Add-Type -AssemblyName PresentationFramework -ErrorAction SilentlyContinue
        [Windows.MessageBox]::Show($msg, "DDS Console - Error", 'OK', 'Error') | Out-Null
    } catch {
        Write-Host $msg -ForegroundColor Red
    }
    Write-Host $msg -ForegroundColor Red
    try { Stop-Transcript | Out-Null } catch { }
    Read-Host "Press Enter to close"
    exit 1
}

. (Join-Path $PSScriptRoot "DdsSetup.Logic.ps1")
. (Join-Path $PSScriptRoot "DdsConsole.Logic.ps1")

# ── Self-elevate ─────────────────────────────────────────────────
$identity  = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal $identity
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    $argList = @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", $PSCommandPath)
    $argList += @("-InstallRoot", $InstallRoot, "-DataRoot", $DataRoot)
    if ($Mode -ne 'Auto')  { $argList += @("-Mode", $Mode) }
    if ($BundlePath)       { $argList += @("-BundlePath", $BundlePath) }
    $argList += @("-ForUser", $identity.User.Value)
    Start-Process powershell.exe -Verb RunAs -ArgumentList (Join-ProcessArguments $argList)
    exit
}

# A standard user gets here with an administrator's password, and "this
# account" is then the administrator's, not theirs.
$ElevatedAsOther = Test-ElevatedAsOtherUser -OriginalSid $ForUser -CurrentSid $identity.User.Value
$OtherUserText   = ''
if ($ElevatedAsOther) {
    $originalName = 'the person signed in'
    try {
        $originalName = (New-Object Security.Principal.SecurityIdentifier $ForUser).Translate([Security.Principal.NTAccount]).Value -replace '^.*\\', ''
    } catch { Write-Host "Could not look up $ForUser" }
    $OtherUserText = Get-OtherUserText -OriginalName $originalName -CurrentName ($identity.Name -replace '^.*\\', '')
}

Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase

# ── Installed product version ─────────────────────────────────────
function Get-DdsInstalledVersion {
    try {
        $v = (Get-ItemProperty -Path 'HKLM:\SOFTWARE\DDS' -Name 'Version' -ErrorAction Stop).Version
        if ($v) { return $v }
    } catch { }
    return 'dev'
}
$DdsVersion = Get-DdsInstalledVersion

# ── Paths ─────────────────────────────────────────────────────────
$BinDir              = Join-Path $InstallRoot "bin"
$BootstrapScript     = Join-Path $BinDir      "Bootstrap-DdsDomain.ps1"
$EnrollDeviceScript  = Join-Path $BinDir      "Enroll-DdsDevice.ps1"
$ResetScript         = Join-Path $BinDir      "Reset-DdsBootstrap.ps1"
$StateScript         = Join-Path $BinDir      "Get-DdsOnboardingState.ps1"
$NodeBin             = Join-Path $BinDir      "dds-node.exe"
$DdsBin              = Join-Path $BinDir      "dds.exe"
$EnrollUserBin       = Join-Path $BinDir      "dds-enroll-user.exe"
# The node's local API listens on this named pipe (see node.toml
# [network].api_addr). The `dds` CLI reaches it with the `pipe:` scheme.
$NodeUrl             = 'pipe:dds-api'
$TrayAgent           = Join-Path $BinDir      "DdsTrayAgent.exe"
$AuthBridgeLog       = Join-Path $DataRoot    "authbridge.log"
$NodeLog             = Join-Path $DataRoot    "logs\dds-node.log"
$AppliedStateFile    = Join-Path $DataRoot    "applied-state.json"
$ProvisionBundle     = Join-Path $DataRoot    "provision.dds"
$NodeData            = Join-Path $DataRoot    "node-data"
$AdmissionCert       = Join-Path $NodeData    "admission.cbor"
$DomainTomlFile      = Join-Path $NodeData    "domain.toml"
$NodeConfigFile      = Join-Path $InstallRoot "config\node.toml"
$DomainKeyFile       = Join-Path $NodeData    "domain_key.bin"
$VerifyScript        = Join-Path $BinDir      "Verify-DdsReplication.ps1"
$SetupLogicScript    = Join-Path $PSScriptRoot "DdsSetup.Logic.ps1"
$PowerShellExe       = "$env:WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe"

# ── Initial state probe ───────────────────────────────────────────
function Get-OnboardingState {
    if (Test-Path $StateScript) {
        try {
            return & $StateScript -InstallRoot $InstallRoot -DataRoot $DataRoot -BundlePath $BundlePath -UserSid $ForUser
        } catch {
            Write-Host "Get-DdsOnboardingState.ps1 failed: $($_.Exception.Message)" -ForegroundColor Yellow
        }
    }
    # Fallback minimal state (e.g., running from source tree pre-install).
    return [pscustomobject]@{
        DomainProvisioned   = (Test-Path (Join-Path $NodeData 'domain.toml'))
        BundleValid         = $false
        BundlePath          = $BundlePath
        ResumeMarker        = $null
        VaultHasCurrentUser = $null
        Branch              = 'Welcome'
    }
}
$state = Get-OnboardingState

# Resolve initial page from -Mode + state probe.
function Resolve-InitialPage {
    param($Mode, $State)
    switch ($Mode) {
        'NewDomain'  { return 'PageNewDomain_Identity' }
        'JoinDomain' { return 'PageJoinDomain_Bundle' }
        'EnrollUser' { return 'PageEnrollUser_Explainer' }
        'Health'     { return 'PageHealth' }
        'UsersPolicy' { return 'PagePolicy' }
        default {
            switch ($State.Branch) {
                'NewDomain'        { return 'PageWelcome' }   # Welcome highlights it.
                'JoinDomain'       { return 'PageJoinDomain_Bundle' }
                'EnrollUser'       { return 'PageWelcome' }
                'Health'           { return 'PageHealth' }
                'ResumeBootstrap'  { return 'PageResume' }
                default            { return 'PageWelcome' }
            }
        }
    }
}

# ── XAML ──────────────────────────────────────────────────────────
[xml]$xaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="DDS Setup" Height="640" Width="820"
        WindowStartupLocation="CenterScreen"
        FontFamily="Segoe UI" FontSize="13">
  <Grid>
    <Grid.RowDefinitions>
      <RowDefinition Height="Auto"/>
      <RowDefinition Height="*"/>
      <RowDefinition Height="Auto"/>
    </Grid.RowDefinitions>

    <!-- Header -->
    <Border Grid.Row="0" Background="#003366" Padding="14,10">
      <Grid>
        <Grid.ColumnDefinitions>
          <ColumnDefinition Width="*"/>
          <ColumnDefinition Width="Auto"/>
        </Grid.ColumnDefinitions>
        <StackPanel>
          <TextBlock x:Name="HdrTitle" Text="DDS Setup" Foreground="White"
                     FontSize="20" FontWeight="SemiBold"/>
          <TextBlock x:Name="HdrSubtitle" Text="" Foreground="#cfdcec"
                     FontSize="12" Margin="0,2,0,0"/>
        </StackPanel>
        <TextBlock x:Name="HdrVersion" Grid.Column="1"
                   Text="" Foreground="#cfdcec"
                   VerticalAlignment="Center"/>
      </Grid>
    </Border>

    <!-- Pages — one Grid visible at a time -->
    <Grid Grid.Row="1" Margin="20">

      <!-- ============ Welcome / role picker ============ -->
      <Grid x:Name="PageWelcome" Visibility="Collapsed">
        <Grid.RowDefinitions>
          <RowDefinition Height="Auto"/>
          <RowDefinition Height="Auto"/>
          <RowDefinition Height="*"/>
          <RowDefinition Height="Auto"/>
        </Grid.RowDefinitions>
        <TextBlock Grid.Row="0" FontSize="16" FontWeight="SemiBold"
                   Text="What would you like to do?"/>
        <TextBlock Grid.Row="1" Foreground="#555555" Margin="0,4,0,12" TextWrapping="Wrap"
                   x:Name="WelcomeDetected"
                   Text="Pick the option that matches your role on this machine."/>
        <ScrollViewer Grid.Row="2" VerticalScrollBarVisibility="Auto">
        <StackPanel>
          <Border x:Name="TileNewDomain" CornerRadius="6" BorderBrush="#cccccc"
                  BorderThickness="1" Padding="14" Margin="0,0,0,10" Background="White"
                  Cursor="Hand">
            <StackPanel>
              <TextBlock FontSize="15" FontWeight="SemiBold"
                         Text="Start a new DDS domain"/>
              <TextBlock Foreground="#555555" Margin="0,4,0,0" TextWrapping="Wrap"
                         Text="Use this if you are setting up DDS for the first time and this machine should become the founding node of a new domain. You'll need a FIDO2 security key plugged in."/>
            </StackPanel>
          </Border>
          <Border x:Name="TileJoinDomain" CornerRadius="6" BorderBrush="#cccccc"
                  BorderThickness="1" Padding="14" Margin="0,0,0,10" Background="White"
                  Cursor="Hand">
            <StackPanel>
              <TextBlock FontSize="15" FontWeight="SemiBold"
                         Text="Join an existing DDS domain"/>
              <TextBlock Foreground="#555555" Margin="0,4,0,0" TextWrapping="Wrap"
                         Text="Use this if your administrator has given you a *.dds provision bundle file from another machine in the domain."/>
            </StackPanel>
          </Border>
          <Border x:Name="TileEnrollUser" CornerRadius="6" BorderBrush="#cccccc"
                  BorderThickness="1" Padding="14" Margin="0,0,0,10" Background="White"
                  Cursor="Hand">
            <StackPanel>
              <TextBlock FontSize="15" FontWeight="SemiBold"
                         Text="Set up passwordless sign-in for this account"/>
              <TextBlock Foreground="#555555" Margin="0,4,0,0" TextWrapping="Wrap"
                         Text="Use this if this machine is already part of a domain but you sign in with a Windows password. You'll register a FIDO2 key for your account."/>
            </StackPanel>
          </Border>
          <Border x:Name="TileUsersPolicy" CornerRadius="6" BorderBrush="#cccccc"
                  BorderThickness="1" Padding="14" Margin="0,0,0,10" Background="White"
                  Cursor="Hand">
            <StackPanel>
              <TextBlock FontSize="15" FontWeight="SemiBold"
                         Text="Create a user account / manage policy"/>
              <TextBlock Foreground="#555555" Margin="0,4,0,0" TextWrapping="Wrap"
                         Text="Admin: create a new Windows account for an enrolled DDS user (passwordless first-logon), or publish registry / service / password policy to the domain."/>
            </StackPanel>
          </Border>
          <Border x:Name="TileHealth" CornerRadius="6" BorderBrush="#cccccc"
                  BorderThickness="1" Padding="14" Margin="0,0,0,2" Background="White" Cursor="Hand">
            <StackPanel>
              <TextBlock FontSize="15" FontWeight="SemiBold"
                         Text="View status / open Tray Agent"/>
              <TextBlock Foreground="#555555" Margin="0,4,0,0" TextWrapping="Wrap"
                         Text="Skip onboarding and jump to the service status view."/>
            </StackPanel>
          </Border>
        </StackPanel>
        </ScrollViewer>
      </Grid>

      <!-- ============ Resume bootstrap ============ -->
      <Grid x:Name="PageResume" Visibility="Collapsed">
        <Grid.RowDefinitions>
          <RowDefinition Height="Auto"/>
          <RowDefinition Height="Auto"/>
          <RowDefinition Height="*"/>
        </Grid.RowDefinitions>
        <TextBlock Grid.Row="0" FontSize="16" FontWeight="SemiBold"
                   Text="A previous bootstrap was interrupted"/>
        <TextBlock Grid.Row="1" Foreground="#555555" Margin="0,4,0,12" TextWrapping="Wrap"
                   x:Name="ResumeDetail"
                   Text="The wizard found a half-completed bootstrap on this machine."/>
        <StackPanel Grid.Row="2" Orientation="Vertical">
          <Button x:Name="BtnResumeRestart" Content="Discard and start over (wipe state)"
                  Padding="12,6" Margin="0,0,0,10" HorizontalAlignment="Left"/>
          <Button x:Name="BtnResumeNew" Content="Continue to Welcome page"
                  Padding="12,6" HorizontalAlignment="Left"/>
        </StackPanel>
      </Grid>

      <!-- ============ Branch A: Identity ============ -->
      <Grid x:Name="PageNewDomain_Identity" Visibility="Collapsed">
        <Grid.RowDefinitions>
          <RowDefinition Height="Auto"/>
          <RowDefinition Height="Auto"/>
          <RowDefinition Height="Auto"/>
          <RowDefinition Height="Auto"/>
          <RowDefinition Height="*"/>
        </Grid.RowDefinitions>
        <TextBlock Grid.Row="0" FontSize="16" FontWeight="SemiBold"
                   Text="Step 1 of 4 — Domain identity"/>
        <TextBlock Grid.Row="1" Foreground="#555555" Margin="0,4,0,16" TextWrapping="Wrap"
                   Text="Pick a name and short organization tag for this DDS domain. The name is shown to operators; the org tag groups gossip topics and should be 4-16 lowercase letters / digits."/>
        <Grid Grid.Row="2" Margin="0,0,0,10">
          <Grid.ColumnDefinitions>
            <ColumnDefinition Width="140"/>
            <ColumnDefinition Width="*"/>
          </Grid.ColumnDefinitions>
          <Grid.RowDefinitions>
            <RowDefinition Height="Auto"/>
            <RowDefinition Height="Auto"/>
            <RowDefinition Height="Auto"/>
            <RowDefinition Height="Auto"/>
          </Grid.RowDefinitions>
          <Label Grid.Row="0" Grid.Column="0" Content="Domain name:" VerticalAlignment="Center"/>
          <TextBox Grid.Row="0" Grid.Column="1" x:Name="TbName" Text="acme.corp"
                   Margin="0,3" Padding="6,4"/>
          <Label Grid.Row="1" Grid.Column="0" Content="Org tag:" VerticalAlignment="Center"/>
          <TextBox Grid.Row="1" Grid.Column="1" x:Name="TbOrg" Text="acme"
                   Margin="0,3" Padding="6,4"/>
          <Label Grid.Row="2" Grid.Column="0" Content="First administrator:" VerticalAlignment="Center"/>
          <TextBox Grid.Row="2" Grid.Column="1" x:Name="TbAdminName" MaxLength="60"
                   ToolTip="The name of the person whose security key will approve people. It is shown in the lists."
                   Margin="0,3" Padding="6,4"/>
          <CheckBox Grid.Row="3" Grid.Column="1" x:Name="CbForce" Margin="0,8,0,0"
                    Content="Wipe any existing domain state on this machine (required if re-bootstrapping)"/>
        </Grid>
        <TextBlock Grid.Row="3" x:Name="TbIdentityWarn" Foreground="#cc4400" Margin="0,4,0,0"
                   TextWrapping="Wrap" Text=""/>
      </Grid>

      <!-- ============ Branch A: Key protection ============ -->
      <Grid x:Name="PageNewDomain_KeyProtection" Visibility="Collapsed">
        <Grid.RowDefinitions>
          <RowDefinition Height="Auto"/>
          <RowDefinition Height="Auto"/>
          <RowDefinition Height="Auto"/>
          <RowDefinition Height="*"/>
        </Grid.RowDefinitions>
        <TextBlock Grid.Row="0" FontSize="16" FontWeight="SemiBold"
                   Text="Step 2 of 4 — Domain key protection"/>
        <TextBlock Grid.Row="1" Foreground="#555555" Margin="0,4,0,16" TextWrapping="Wrap"
                   Text="The domain signing key needs to be wrapped with something only you can produce. The default is a FIDO2 hardware key, which is the most secure option and what we recommend. Choose passphrase only if no FIDO2 key is available."/>
        <StackPanel Grid.Row="2">
          <TextBlock Foreground="#B33A00" TextWrapping="Wrap" Margin="0,0,0,12"
                     Text="The domain key is needed to add, renew and block machines. If a security key protects it and that security key is lost, the domain cannot be managed any more. There is no spare key. The same is true for a passphrase that is forgotten."/>
          <RadioButton x:Name="RbFido2" Content="FIDO2 hardware key (recommended) — touch your security key when prompted."
                       IsChecked="True" Margin="0,0,0,8"/>
          <RadioButton x:Name="RbPass"  Content="Passphrase — you'll type a passphrase you remember. Less secure than FIDO2."/>
        </StackPanel>
      </Grid>

      <!-- ============ Branch A: Run ============ -->
      <Grid x:Name="PageNewDomain_Run" Visibility="Collapsed">
        <Grid.RowDefinitions>
          <RowDefinition Height="Auto"/>
          <RowDefinition Height="Auto"/>
          <RowDefinition Height="Auto"/>
          <RowDefinition Height="Auto"/>
          <RowDefinition Height="*"/>
        </Grid.RowDefinitions>
        <TextBlock Grid.Row="0" FontSize="16" FontWeight="SemiBold"
                   Text="Step 3 of 4 — Bootstrapping the domain"/>
        <TextBlock Grid.Row="1" Foreground="#555555" Margin="0,4,0,12" TextWrapping="Wrap"
                   Text="A new console window will open shortly. Follow its prompts to protect the domain key. Once bootstrap finishes, you'll be asked to touch your FIDO2 key once more to register yourself as the first admin. Progress is mirrored here."/>
        <Border Grid.Row="2" BorderBrush="#cccccc" BorderThickness="1" Padding="6" Margin="0,0,0,8">
          <ItemsControl x:Name="Steps">
            <ItemsControl.ItemTemplate>
              <DataTemplate>
                <StackPanel Orientation="Horizontal" Margin="0,1">
                  <TextBlock Text="{Binding Icon}" FontSize="14" Width="22"/>
                  <TextBlock Text="{Binding Label}" Foreground="{Binding Color}"/>
                </StackPanel>
              </DataTemplate>
            </ItemsControl.ItemTemplate>
          </ItemsControl>
        </Border>
        <TextBlock Grid.Row="3" x:Name="TbStatus" Text="Ready." Margin="0,0,0,4" FontWeight="SemiBold"/>
        <TextBox Grid.Row="4" x:Name="TbLog" IsReadOnly="True" FontFamily="Consolas" FontSize="11"
                 VerticalScrollBarVisibility="Auto" HorizontalScrollBarVisibility="Auto"
                 TextWrapping="NoWrap" Background="#1e1e1e" Foreground="#dcdcdc"/>
      </Grid>

      <!-- ============ Branch A: Done ============ -->
      <Grid x:Name="PageNewDomain_Done" Visibility="Collapsed">
        <Grid.RowDefinitions>
          <RowDefinition Height="Auto"/>
          <RowDefinition Height="Auto"/>
          <RowDefinition Height="Auto"/>
          <RowDefinition Height="*"/>
        </Grid.RowDefinitions>
        <TextBlock Grid.Row="0" x:Name="TbDoneTitle" FontSize="16" FontWeight="SemiBold" TextWrapping="Wrap"/>
        <StackPanel Grid.Row="1" Margin="0,8,0,12">
          <TextBlock x:Name="TbDoneDomainId"   FontFamily="Consolas" Margin="0,0,0,2"/>
          <TextBlock x:Name="TbDoneDeviceUrn"  FontFamily="Consolas" Margin="0,0,0,2"/>
          <TextBlock x:Name="TbDonePeerId"     FontFamily="Consolas"/>
        </StackPanel>
        <StackPanel Grid.Row="2" Margin="0,0,0,16">
          <TextBlock x:Name="TbDoneAdminStatus" TextWrapping="Wrap"/>
          <Button x:Name="BtnDoneRetryAdmin" Content="Register admin key" Padding="14,6" Margin="0,8,0,0"
                  HorizontalAlignment="Left" Visibility="Collapsed"/>
        </StackPanel>
        <ScrollViewer Grid.Row="3" VerticalScrollBarVisibility="Auto">
        <StackPanel Orientation="Vertical">
          <TextBlock x:Name="TbDoneBackup" Foreground="#B33A00" TextWrapping="Wrap" Margin="0,0,0,12"/>
          <TextBlock Foreground="#555555" Margin="0,0,0,8" TextWrapping="Wrap"
                     Text="To add another machine to this domain, save the provision bundle, copy it to that machine and double-click it there."/>
          <Button x:Name="BtnDoneSaveBundle" Content="Save provision bundle..." Padding="14,6" HorizontalAlignment="Left"/>
          <TextBlock x:Name="TbDoneBundleStatus" Foreground="#555555" TextWrapping="Wrap" Margin="0,6,0,12"/>
          <TextBox x:Name="TbDoneConnect" IsReadOnly="True" BorderThickness="0" Background="Transparent"
                   TextWrapping="Wrap" Margin="0,0,0,12"/>
          <Button x:Name="BtnDoneTray" Content="Open Tray Agent" Padding="14,6" HorizontalAlignment="Left"/>
        </StackPanel>
        </ScrollViewer>
      </Grid>

      <!-- ============ Branch B: Bundle ============ -->
      <Grid x:Name="PageJoinDomain_Bundle" Visibility="Collapsed">
        <Grid.RowDefinitions>
          <RowDefinition Height="Auto"/>
          <RowDefinition Height="Auto"/>
          <RowDefinition Height="*"/>
          <RowDefinition Height="Auto"/>
        </Grid.RowDefinitions>
        <TextBlock Grid.Row="0" FontSize="16" FontWeight="SemiBold"
                   Text="Step 1 of 3 — Provision bundle"/>
        <TextBlock Grid.Row="1" Foreground="#555555" Margin="0,4,0,12" TextWrapping="Wrap"
                   Text="Drop the *.dds provision bundle your administrator gave you here, or click Browse. You will need the administrator's security key (or the domain passphrase) and the bundle fingerprint."/>
        <Border Grid.Row="2" BorderBrush="#999999" BorderThickness="2" CornerRadius="6"
                Background="#f7f7f7" AllowDrop="True" x:Name="DropTarget">
          <Grid>
            <StackPanel HorizontalAlignment="Center" VerticalAlignment="Center">
              <TextBlock x:Name="TbDropHint" FontSize="14" Foreground="#666666"
                         HorizontalAlignment="Center"
                         Text="Drop a *.dds file here"/>
              <TextBlock Foreground="#999999" FontSize="11" HorizontalAlignment="Center" Margin="0,4,0,0"
                         Text="or use Browse below"/>
            </StackPanel>
          </Grid>
        </Border>
        <StackPanel Grid.Row="3" Orientation="Horizontal" Margin="0,8,0,0">
          <Button x:Name="BtnJoinBrowse" Content="Browse..." Padding="14,6" Margin="0,0,8,0"/>
          <TextBlock x:Name="TbJoinSelectedPath" VerticalAlignment="Center"
                     Foreground="#555555" FontFamily="Consolas"/>
        </StackPanel>
      </Grid>

      <!-- ============ Branch B: Confirm + unseal ============ -->
      <Grid x:Name="PageJoinDomain_Confirm" Visibility="Collapsed">
        <Grid.RowDefinitions>
          <RowDefinition Height="Auto"/>
          <RowDefinition Height="Auto"/>
          <RowDefinition Height="Auto"/>
          <RowDefinition Height="*"/>
        </Grid.RowDefinitions>
        <TextBlock Grid.Row="0" FontSize="16" FontWeight="SemiBold"
                   Text="Step 2 of 3 — Unseal and join"/>
        <Border Grid.Row="1" BorderBrush="#cccccc" BorderThickness="1" Padding="10" Margin="0,8,0,12">
          <StackPanel>
            <TextBlock x:Name="TbJoinBundleSummary" FontFamily="Consolas"
                       Text="(bundle details)"/>
          </StackPanel>
        </Border>
        <TextBlock Grid.Row="2" Foreground="#555555" Margin="0,0,0,12" TextWrapping="Wrap"
                   Text="A second window opens now. In that window: compare the bundle fingerprint with the one your administrator gave you and confirm it, then touch the ADMIN security key (or type the domain passphrase). This page continues by itself afterwards."/>
        <TextBox Grid.Row="3" x:Name="TbJoinLog" IsReadOnly="True" FontFamily="Consolas" FontSize="11"
                 VerticalScrollBarVisibility="Auto" HorizontalScrollBarVisibility="Auto"
                 TextWrapping="NoWrap" Background="#1e1e1e" Foreground="#dcdcdc"/>
      </Grid>

      <!-- ============ Branch B: Device enroll ============ -->
      <Grid x:Name="PageJoinDomain_DeviceEnroll" Visibility="Collapsed">
        <Grid.RowDefinitions>
          <RowDefinition Height="Auto"/>
          <RowDefinition Height="Auto"/>
          <RowDefinition Height="Auto"/>
          <RowDefinition Height="*"/>
        </Grid.RowDefinitions>
        <TextBlock Grid.Row="0" FontSize="16" FontWeight="SemiBold"
                   Text="Step 3 of 3 — Register this device"/>
        <TextBlock Grid.Row="1" Foreground="#555555" Margin="0,4,0,12" TextWrapping="Wrap"
                   Text="Starting services and registering this machine with the domain..."/>
        <TextBlock Grid.Row="2" x:Name="TbDeviceEnrollStatus" Margin="0,0,0,8" FontWeight="SemiBold"
                   Text="Working..."/>
        <TextBox Grid.Row="3" x:Name="TbDeviceEnrollLog" IsReadOnly="True" FontFamily="Consolas" FontSize="11"
                 VerticalScrollBarVisibility="Auto" HorizontalScrollBarVisibility="Auto"
                 TextWrapping="NoWrap" Background="#1e1e1e" Foreground="#dcdcdc"/>
      </Grid>

      <!-- ============ Branch B: Done ============ -->
      <Grid x:Name="PageJoinDomain_Done" Visibility="Collapsed">
        <Grid.RowDefinitions>
          <RowDefinition Height="Auto"/>
          <RowDefinition Height="Auto"/>
          <RowDefinition Height="*"/>
        </Grid.RowDefinitions>
        <TextBlock Grid.Row="0" FontSize="16" FontWeight="SemiBold" Foreground="#107C10"
                   Text="Joined the domain successfully"/>
        <StackPanel Grid.Row="1" Margin="0,8,0,16">
          <TextBlock x:Name="TbJoinDoneDeviceUrn" FontFamily="Consolas" Margin="0,0,0,2"/>
        </StackPanel>
        <ScrollViewer Grid.Row="2" VerticalScrollBarVisibility="Auto">
        <StackPanel Orientation="Vertical">
          <TextBox x:Name="TbJoinDoneConnect" IsReadOnly="True" BorderThickness="0" Background="Transparent"
                   TextWrapping="Wrap" Margin="0,0,0,12"/>
          <Button x:Name="BtnJoinDoneTray" Content="Open Tray Agent" Padding="14,6" HorizontalAlignment="Left" Margin="0,0,0,8"/>
          <TextBlock Foreground="#555555" TextWrapping="Wrap"
                     Text="Next, set up passwordless sign-in. For anyone: open 'Users &amp; Policy' &gt; 'Create a Windows account for a person'. For your own existing Windows account, if it is an administrator: 'Set up passwordless sign-in for this account' on the start page."/>
        </StackPanel>
        </ScrollViewer>
      </Grid>

      <!-- ============ Branch C: Explainer ============ -->
      <Grid x:Name="PageEnrollUser_Explainer" Visibility="Collapsed">
        <Grid.RowDefinitions>
          <RowDefinition Height="Auto"/>
          <RowDefinition Height="Auto"/>
          <RowDefinition Height="*"/>
        </Grid.RowDefinitions>
        <TextBlock Grid.Row="0" FontSize="16" FontWeight="SemiBold"
                   Text="Step 1 of 4 — Register a key for THIS account"/>
        <TextBlock Grid.Row="1" Foreground="#555555" Margin="0,4,0,12" TextWrapping="Wrap"
                   x:Name="TbEnrollExplain"
                   Text="This registers a security key for the Windows account you are currently signed in as. The new DDS user will be named after this account, so only this account's owner should register their key here."/>
        <StackPanel Grid.Row="2">
          <TextBlock FontWeight="SemiBold" Margin="0,0,0,4" Text="You'll need:"/>
          <TextBlock Margin="0,0,0,2" Text="• To be signed in as the person whose key you're registering (the DDS user is named after this account)"/>
          <TextBlock Margin="0,0,0,2" Text="• Your current Windows password (used once to verify you, then encrypted with your key)"/>
          <TextBlock Margin="0,0,0,2" Text="• A FIDO2 security key plugged in"/>
          <TextBlock Text="• To touch the key twice when prompted"/>
        </StackPanel>
      </Grid>

      <!-- ============ Branch C: Password ============ -->
      <Grid x:Name="PageEnrollUser_Password" Visibility="Collapsed">
        <Grid.RowDefinitions>
          <RowDefinition Height="Auto"/>
          <RowDefinition Height="Auto"/>
          <RowDefinition Height="Auto"/>
          <RowDefinition Height="Auto"/>
          <RowDefinition Height="*"/>
        </Grid.RowDefinitions>
        <TextBlock Grid.Row="0" FontSize="16" FontWeight="SemiBold"
                   Text="Step 2 of 4 — Windows password"/>
        <TextBlock Grid.Row="1" Foreground="#555555" Margin="0,4,0,12" TextWrapping="Wrap"
                   Text="Type your Windows password below. We verify it locally and store an encrypted copy that only your security key can unlock."/>
        <PasswordBox Grid.Row="2" x:Name="PwBox" Padding="6,4" Margin="0,0,0,8"/>
        <TextBlock Grid.Row="3" x:Name="TbPwStatus" Foreground="#cc4400" TextWrapping="Wrap"/>
      </Grid>

      <!-- ============ Branch C: Touch ============ -->
      <Grid x:Name="PageEnrollUser_Touch" Visibility="Collapsed">
        <Grid.RowDefinitions>
          <RowDefinition Height="Auto"/>
          <RowDefinition Height="Auto"/>
          <RowDefinition Height="Auto"/>
          <RowDefinition Height="*"/>
        </Grid.RowDefinitions>
        <TextBlock Grid.Row="0" FontSize="16" FontWeight="SemiBold"
                   Text="Step 3 of 4 — Touch your security key"/>
        <TextBlock Grid.Row="1" x:Name="TbTouchStatus" FontSize="14" Margin="0,8,0,4"
                   Text="Initializing..."/>
        <TextBlock Grid.Row="2" Foreground="#555555" Margin="0,0,0,12" TextWrapping="Wrap"
                   Text="Windows will pop a prompt asking you to touch your key. Touch it when it does — the wizard will pick it up automatically."/>
        <TextBox Grid.Row="3" x:Name="TbEnrollLog" IsReadOnly="True" FontFamily="Consolas" FontSize="11"
                 VerticalScrollBarVisibility="Auto" HorizontalScrollBarVisibility="Auto"
                 TextWrapping="NoWrap" Background="#1e1e1e" Foreground="#dcdcdc"/>
      </Grid>

      <!-- ============ Branch C: Awaiting approval ============ -->
      <Grid x:Name="PageEnrollUser_AwaitingApproval" Visibility="Collapsed">
        <Grid.RowDefinitions>
          <RowDefinition Height="Auto"/>
          <RowDefinition Height="Auto"/>
          <RowDefinition Height="Auto"/>
          <RowDefinition Height="Auto"/>
          <RowDefinition Height="*"/>
        </Grid.RowDefinitions>
        <TextBlock Grid.Row="0" FontSize="16" FontWeight="SemiBold" Foreground="#107C10"
                   Text="Step 4 of 4 — Waiting for admin approval"/>
        <TextBlock Grid.Row="1" Margin="0,8,0,4" FontFamily="Consolas"
                   x:Name="TbEnrollUrn" Text=""/>
        <TextBlock Grid.Row="2" Foreground="#555555" Margin="0,8,0,12" TextWrapping="Wrap"
                   Text="Your enrollment was posted. An administrator must now approve it: tray icon &gt; Approve Enrollments..., or 'Users &amp; Policy' step 4 in this console. You can close this window — passwordless sign-in becomes active once approved."/>
        <TextBlock Grid.Row="3" x:Name="TbEnrollPollStatus" Foreground="#555555" Margin="0,0,0,8" TextWrapping="Wrap"/>
      </Grid>

      <!-- ============ Health ============ -->
      <Grid x:Name="PageHealth" Visibility="Collapsed">
        <Grid.RowDefinitions>
          <RowDefinition Height="Auto"/>
          <RowDefinition Height="Auto"/>
          <RowDefinition Height="Auto"/>
          <RowDefinition Height="*"/>
          <RowDefinition Height="Auto"/>
        </Grid.RowDefinitions>
        <TextBlock Grid.Row="0" FontSize="16" FontWeight="SemiBold" Text="Service status"/>
        <DataGrid Grid.Row="1" x:Name="DgServices" AutoGenerateColumns="False" CanUserAddRows="False"
                  HeadersVisibility="Column" GridLinesVisibility="Horizontal" Margin="0,8,0,8" Height="120"
                  IsReadOnly="True">
          <DataGrid.Columns>
            <DataGridTextColumn Header="Service"   Binding="{Binding Name}"      Width="160"/>
            <DataGridTextColumn Header="Status"    Binding="{Binding Status}"    Width="120"/>
            <DataGridTextColumn Header="StartType" Binding="{Binding StartType}" Width="100"/>
            <DataGridTextColumn Header="Bin path"  Binding="{Binding BinPath}"   Width="*"/>
          </DataGrid.Columns>
        </DataGrid>
        <ScrollViewer Grid.Row="2" VerticalScrollBarVisibility="Auto" MaxHeight="170" Margin="0,0,0,8">
        <StackPanel>
          <TextBlock x:Name="TbPipe"     Text="" TextWrapping="Wrap"/>
          <TextBlock x:Name="TbNodeStatus"   TextWrapping="Wrap"/>
          <TextBlock x:Name="TbNodeWarnings" TextWrapping="Wrap" Foreground="#B33A00"/>
          <TextBlock x:Name="TbStateInv" Text="" TextWrapping="Wrap" FontFamily="Consolas"/>
          <TextBlock TextWrapping="Wrap" Foreground="#555555" Margin="0,6,0,0"
                     Text="An administrator can approve people for 365 days. 'Manage people &amp; admins...' shows until when, and how to get a second administrator in time."/>
          <TextBlock x:Name="TbHealthMsg" TextWrapping="Wrap" Foreground="#B33A00" Margin="0,6,0,0"/>
        </StackPanel>
        </ScrollViewer>
        <TabControl Grid.Row="3">
          <TabItem Header="Policies and software on this PC">
            <DockPanel>
              <TextBlock DockPanel.Dock="Top" x:Name="TbApplied" TextWrapping="Wrap" Margin="4"/>
              <DataGrid x:Name="DgApplied" AutoGenerateColumns="False" CanUserAddRows="False" IsReadOnly="True"
                        HeadersVisibility="Column" GridLinesVisibility="Horizontal">
                <DataGrid.Columns>
                  <DataGridTextColumn Header="Kind"   Binding="{Binding Kind}"   Width="70"/>
                  <DataGridTextColumn Header="ID"     Binding="{Binding Id}"     Width="200"/>
                  <DataGridTextColumn Header="Status" Binding="{Binding Status}" Width="90"/>
                  <DataGridTextColumn Header="Time"   Binding="{Binding Time}"   Width="115"/>
                  <DataGridTextColumn Header="Reason" Binding="{Binding Reason}" Width="*">
                    <DataGridTextColumn.ElementStyle>
                      <Style TargetType="TextBlock"><Setter Property="TextWrapping" Value="Wrap"/></Style>
                    </DataGridTextColumn.ElementStyle>
                  </DataGridTextColumn>
                </DataGrid.Columns>
              </DataGrid>
            </DockPanel>
          </TabItem>
          <TabItem Header="authbridge.log (tail)">
            <TextBox x:Name="TbLogTail" IsReadOnly="True" FontFamily="Consolas" FontSize="11"
                     VerticalScrollBarVisibility="Auto" HorizontalScrollBarVisibility="Auto"
                     TextWrapping="NoWrap" Background="#1e1e1e" Foreground="#dcdcdc"/>
          </TabItem>
        </TabControl>
        <WrapPanel Grid.Row="4" HorizontalAlignment="Right" Margin="0,8,0,0">
          <Button x:Name="BtnUsersPolicy" Content="Users &amp; Policy..." Padding="14,4" Margin="4"/>
          <Button x:Name="BtnManage" Content="Manage people &amp; admins..." Padding="14,4" Margin="4"/>
          <Button x:Name="BtnDecommission" Content="Leave domain..." Padding="14,4" Margin="4"/>
          <Button x:Name="BtnRefresh" Content="Refresh now" Padding="14,4" Margin="4"/>
          <Button x:Name="BtnTray"    Content="Open Tray Agent" Padding="14,4" Margin="4"/>
          <Button x:Name="BtnStartAll" Content="Start all services" Padding="14,4" Margin="4"/>
          <Button x:Name="BtnStopAll"  Content="Stop all services"  Padding="14,4" Margin="4"/>
          <Button x:Name="BtnVerifyReplication" Content="Check replication" Padding="14,4" Margin="4"/>
          <Button x:Name="BtnHealthSaveBundle" Content="Save provision bundle..." Padding="14,4" Margin="4"
                  Visibility="Collapsed"/>
        </WrapPanel>
      </Grid>

      <!-- ============ Users & Policy ============ -->
      <Grid x:Name="PagePolicy" Visibility="Collapsed">
        <Grid.RowDefinitions>
          <RowDefinition Height="Auto"/>
          <RowDefinition Height="*"/>
          <RowDefinition Height="Auto"/>
        </Grid.RowDefinitions>

        <!-- Publisher authorization banner -->
        <Border Grid.Row="0" x:Name="PubBanner" Background="#FFF4CE" BorderBrush="#E0C36B"
                BorderThickness="1" CornerRadius="3" Padding="10" Margin="0,0,0,8">
          <Grid>
            <Grid.ColumnDefinitions>
              <ColumnDefinition Width="*"/>
              <ColumnDefinition Width="Auto"/>
            </Grid.ColumnDefinitions>
            <TextBlock Grid.Column="0" x:Name="TbPubStatus" TextWrapping="Wrap"
                       VerticalAlignment="Center" Text="Checking publish authorization..."/>
            <StackPanel Grid.Column="1" Orientation="Horizontal" VerticalAlignment="Center">
              <Button x:Name="BtnPubAuthorize" Content="Authorize this machine" Padding="8,3"
                      Margin="8,0,0,0" Visibility="Collapsed"/>
              <Button x:Name="BtnPubCopyGrant" Content="Copy machine ID" Padding="8,3"
                      Margin="8,0,0,0" Visibility="Collapsed"/>
              <Button x:Name="BtnPubCheck" Content="Re-check" Padding="8,3" Margin="8,0,0,0"/>
            </StackPanel>
          </Grid>
        </Border>

        <ScrollViewer Grid.Row="1" VerticalScrollBarVisibility="Auto">
          <StackPanel>
            <!-- New user account (first-account claim) -->
            <GroupBox Header="Create a Windows account for a person" Padding="12" Margin="0,0,0,10">
              <StackPanel>
                <TextBlock TextWrapping="Wrap" Foreground="#444444" Margin="0,0,0,12"
                           Text="Onboard anyone onto DDS with their security key -- from THIS machine, whatever account you're signed in as. No password is ever typed and no borrowed account is used: the computers you choose create the person's Windows account by themselves, and the person signs in there with their key."/>

                <!-- 1. The person -->
                <TextBlock Text="1.  Who is the account for?" FontWeight="SemiBold" Margin="0,0,0,4"/>
                <Grid Margin="0,0,0,2">
                  <Grid.ColumnDefinitions>
                    <ColumnDefinition Width="150"/>
                    <ColumnDefinition Width="*"/>
                  </Grid.ColumnDefinitions>
                  <Grid.RowDefinitions>
                    <RowDefinition Height="Auto"/>
                    <RowDefinition Height="Auto"/>
                  </Grid.RowDefinitions>
                  <TextBlock Grid.Row="0" Grid.Column="0" Text="Windows username:" VerticalAlignment="Center" Margin="0,3"/>
                  <StackPanel Grid.Row="0" Grid.Column="1" Orientation="Horizontal" Margin="0,3">
                    <TextBox x:Name="TbAcctUser" Width="200"
                             ToolTip="1-20 characters: letters, numbers, . - _   (no spaces; cannot end with a dot)"/>
                    <TextBlock VerticalAlignment="Center" Foreground="#888888" FontSize="11" Margin="10,0,0,0"
                               Text="e.g. jsmith -- the name they sign in with"/>
                  </StackPanel>
                  <TextBlock Grid.Row="1" Grid.Column="0" Text="Full name:" VerticalAlignment="Center" Margin="0,3"/>
                  <StackPanel Grid.Row="1" Grid.Column="1" Orientation="Horizontal" Margin="0,3">
                    <TextBox x:Name="TbAcctFullName" Width="240"/>
                    <TextBlock VerticalAlignment="Center" Foreground="#888888" FontSize="11" Margin="10,0,0,0"
                               Text="e.g. Jane Smith -- becomes the DDS user's name"/>
                  </StackPanel>
                </Grid>

                <!-- 2. Their key -->
                <TextBlock Text="2.  Their security key" FontWeight="SemiBold" Margin="0,10,0,4"/>
                <Border Background="#EAF3FB" BorderBrush="#B9D6EE" BorderThickness="1" CornerRadius="3"
                        Padding="10" Margin="0,0,0,6">
                  <StackPanel>
                    <TextBlock TextWrapping="Wrap" Foreground="#264a63"
                               Text="New person (no key registered yet): have them plug THEIR security key into this PC, then click Register. They touch their own key -- this creates their DDS identity named after the Full name above. No borrowed account, no password."/>
                    <Button x:Name="BtnEnrollNewPerson" Content="Register this person's key"
                            HorizontalAlignment="Left" Padding="12,4" Margin="0,8,0,0"/>
                    <TextBlock x:Name="TbEnrollNpStatus" Foreground="#264a63" FontSize="11"
                               TextWrapping="Wrap" Margin="0,6,0,0" Text=""/>
                  </StackPanel>
                </Border>
                <StackPanel Orientation="Horizontal" Margin="0,0,0,4">
                  <TextBlock VerticalAlignment="Center" Foreground="#888888" FontSize="11"
                             Text="Already enrolled? Pick them:"/>
                  <ComboBox x:Name="CbClaimSubject" Width="300" IsEditable="False" Margin="8,0,0,0"
                            ToolTip="DDS users already enrolled on this domain."/>
                  <Button x:Name="BtnLoadUsers" Content="Refresh" Padding="8,2" Margin="8,0,0,0"/>
                </StackPanel>
                <TextBlock Foreground="#888888" FontSize="11" TextWrapping="Wrap" Margin="0,4,0,2"
                           Text="DDS identity (filled in by Register, or by picking from the list):"/>
                <TextBox x:Name="TbClaimSubject" FontFamily="Consolas" FontSize="11" IsReadOnly="True"
                         Margin="0,0,0,12" Background="#F3F3F3"/>

                <!-- Groups -->
                <StackPanel Margin="0,0,0,12">
                  <TextBlock Text="Windows groups (optional)" FontWeight="SemiBold"/>
                  <TextBlock Foreground="#666666" FontSize="11" TextWrapping="Wrap" Margin="0,2,0,5"
                             Text="Which Windows groups the account belongs to, separated by commas. Leave 'Users' for a normal account; add 'Administrators' to make them a local admin on the PC."/>
                  <TextBox x:Name="TbAcctGroups" Text="Users" Width="360" HorizontalAlignment="Left"
                           ToolTip="Comma-separated Windows group names, e.g. Users, Remote Desktop Users"/>
                </StackPanel>

                <!-- 3. Which computers -->
                <StackPanel Margin="0,0,0,12">
                  <TextBlock Text="3.  Which computers can this account be created on?" FontWeight="SemiBold"/>
                  <TextBlock Foreground="#666666" FontSize="11" TextWrapping="Wrap" Margin="0,2,0,5"
                             Text="'All computers' is the usual choice. Pick a specific computer if this account should exist only there; publish again to add another computer. Note: accounts are created automatically only on workgroup PCs. PCs joined to Active Directory or Entra ID are not supported yet."/>
                  <RadioButton x:Name="RbAcctAllDevices" GroupName="AcctScope"
                               Content="All computers in the domain" IsChecked="True" Margin="0,0,0,4"/>
                  <StackPanel Orientation="Horizontal">
                    <RadioButton x:Name="RbAcctDevice" GroupName="AcctScope"
                                 Content="Only a specific computer:" VerticalAlignment="Center" Margin="0,0,6,0"/>
                    <ComboBox x:Name="CbAcctDevice" Width="340" IsEditable="False"
                              ToolTip="Windows PCs in this domain. Click Refresh next to the list of people to reload."/>
                  </StackPanel>
                </StackPanel>

                <!-- Password never expires -->
                <StackPanel Margin="0,0,0,12">
                  <CheckBox x:Name="CbAcctPwNever" Content="Password never expires (recommended)" IsChecked="True"/>
                  <TextBlock Foreground="#666666" FontSize="11" TextWrapping="Wrap" Margin="20,2,0,0"
                             Text="Keep this on. DDS manages the password and wraps it with the security key, so it never needs to be changed."/>
                </StackPanel>

                <!-- 4. Approve (in-console admin vouch) -->
                <TextBlock Text="4.  Approve this person (admin)" FontWeight="SemiBold" Margin="0,0,0,4"/>
                <Border Background="#FBF3EA" BorderBrush="#EED9B9" BorderThickness="1" CornerRadius="3"
                        Padding="10" Margin="0,0,0,10">
                  <StackPanel>
                    <TextBlock TextWrapping="Wrap" Foreground="#63482a"
                               Text="An administrator approves the new user by touching the ADMIN security key (not the person's key). This is the same approval the tray's 'Approve Enrollments' does -- now right here, so you don't have to leave this window. It unlocks once step 2 has registered someone (or you pick an enrolled person from the list)."/>
                    <Button x:Name="BtnApproveNewPerson" Content="Approve (touch admin key)" IsEnabled="False"
                            HorizontalAlignment="Left" Padding="12,4" Margin="0,8,0,0"/>
                    <TextBlock x:Name="TbApproveNpStatus" Foreground="#63482a" FontSize="11"
                               TextWrapping="Wrap" Margin="0,6,0,0" Text=""/>
                  </StackPanel>
                </Border>

                <!-- 5. Publish -->
                <TextBlock Text="5.  Create the account" FontWeight="SemiBold" Margin="0,0,0,4"/>
                <Button x:Name="BtnCreateAccount" Content="Publish -- create this account" IsEnabled="False"
                        HorizontalAlignment="Left" Padding="16,6" Margin="0,2,0,2"/>
                <TextBlock Foreground="#666666" FontSize="11" TextWrapping="Wrap" Margin="0,3,0,0"
                           Text="Unlocks once step 4 approves this person. Publishes the account to the domain. The computers you chose create it by themselves, normally within two minutes. After that the person can sign in there with their security key. Progress and errors appear in the Output box below."/>
              </StackPanel>
            </GroupBox>

            <!-- Advanced: author any policy from JSON / templates -->
            <GroupBox Header="Author any policy (registry, services, password, accounts)" Padding="10">
              <StackPanel>
                <StackPanel Orientation="Horizontal" Margin="0,0,0,6">
                  <TextBlock Text="Platform:" VerticalAlignment="Center"/>
                  <ComboBox x:Name="CbPlatform" Width="110" Margin="6,0,16,0">
                    <ComboBoxItem Content="windows" IsSelected="True"/>
                    <ComboBoxItem Content="macos"/>
                    <ComboBoxItem Content="linux"/>
                  </ComboBox>
                  <TextBlock Text="Template:" VerticalAlignment="Center"/>
                  <ComboBox x:Name="CbTemplate" Width="200" Margin="6,0,12,0">
                    <ComboBoxItem Content="Registry value" IsSelected="True"/>
                    <ComboBoxItem Content="Service config"/>
                    <ComboBoxItem Content="Password policy"/>
                    <ComboBoxItem Content="Local account"/>
                    <ComboBoxItem Content="Empty"/>
                  </ComboBox>
                  <Button x:Name="BtnFillTemplate" Content="Insert template" Padding="8,2"/>
                </StackPanel>
                <TextBox x:Name="TbPolicyJson" Height="170" AcceptsReturn="True" AcceptsTab="True"
                         FontFamily="Consolas" FontSize="12" VerticalScrollBarVisibility="Auto"
                         HorizontalScrollBarVisibility="Auto" TextWrapping="NoWrap"
                         Background="#1e1e1e" Foreground="#dcdcdc"/>
                <Button x:Name="BtnPublishJson" Content="Publish policy" HorizontalAlignment="Left"
                        Padding="14,5" Margin="0,8,0,0"/>
              </StackPanel>
            </GroupBox>
          </StackPanel>
        </ScrollViewer>

        <GroupBox Grid.Row="2" Header="Output" Margin="0,8,0,0">
          <TextBox x:Name="TbPolicyLog" Height="96" IsReadOnly="True" FontFamily="Consolas"
                   FontSize="11" VerticalScrollBarVisibility="Auto" HorizontalScrollBarVisibility="Auto"
                   TextWrapping="NoWrap" Background="#1e1e1e" Foreground="#dcdcdc"/>
        </GroupBox>
      </Grid>

      <!-- ============ Manage people & admins ============ -->
      <Grid x:Name="PageManage" Visibility="Collapsed">
        <Grid.RowDefinitions>
          <RowDefinition Height="Auto"/>
          <RowDefinition Height="*"/>
          <RowDefinition Height="Auto"/>
        </Grid.RowDefinitions>

        <StackPanel Grid.Row="0">
          <TextBlock FontSize="16" FontWeight="SemiBold" Text="Manage people &amp; administrators"/>
          <TextBlock Foreground="#555555" Margin="0,4,0,8" TextWrapping="Wrap"
                     Text="Approve or remove people's access, and add or remove administrators. Every change is signed with an ADMIN security key and then confirmed to have replicated to another node before it's reported as done."/>
        </StackPanel>

        <ScrollViewer Grid.Row="1" VerticalScrollBarVisibility="Auto">
          <StackPanel>
            <!-- People -->
            <GroupBox Header="People on this domain" Padding="10" Margin="0,0,0,10">
              <Grid>
                <Grid.ColumnDefinitions>
                  <ColumnDefinition Width="*"/>
                  <ColumnDefinition Width="260"/>
                </Grid.ColumnDefinitions>
                <StackPanel Grid.Column="0" Margin="0,0,10,0">
                  <StackPanel Orientation="Horizontal" Margin="0,0,0,4">
                    <Button x:Name="BtnMgRefreshUsers" Content="Refresh" Padding="10,3"/>
                    <CheckBox x:Name="CbMgShowRevoked" Content="Show removed (offboarded) people"
                              VerticalAlignment="Center" Margin="12,0,0,0"/>
                  </StackPanel>
                  <ListBox x:Name="LbMgUsers" Height="150" FontFamily="Consolas" FontSize="11"/>
                </StackPanel>
                <StackPanel Grid.Column="1">
                  <TextBlock Text="Selected person" FontWeight="SemiBold"/>
                  <TextBlock x:Name="TbMgUserDetail" Foreground="#555555" FontSize="11"
                             TextWrapping="Wrap" Margin="0,2,0,8" Text="(pick a person on the left)"/>
                  <Button x:Name="BtnMgOffboard" Content="Remove access (offboard)…" IsEnabled="False"
                          Padding="10,5" Margin="0,0,0,6"/>
                  <Button x:Name="BtnMgMakeAdmin" Content="Make this person an admin…" IsEnabled="False"
                          Padding="10,5"/>
                  <TextBlock Foreground="#888888" FontSize="10" TextWrapping="Wrap" Margin="0,6,0,0"
                             Text="Only for an ID that was made for approving: on a Windows PC with 'Make THIS PC able to approve' below, on a Mac or Linux computer with 'sudo dds-user'. Somebody who only registered a key to sign in cannot approve anybody, also not as an admin."/>
                </StackPanel>
              </Grid>
            </GroupBox>

            <!-- Admins -->
            <GroupBox Header="Administrators (trusted roots)" Padding="10" Margin="0,0,0,10">
              <Grid>
                <Grid.ColumnDefinitions>
                  <ColumnDefinition Width="*"/>
                  <ColumnDefinition Width="260"/>
                </Grid.ColumnDefinitions>
                <StackPanel Grid.Column="0" Margin="0,0,10,0">
                  <Button x:Name="BtnMgRefreshAdmins" Content="Refresh" Padding="10,3" HorizontalAlignment="Left" Margin="0,0,0,4"/>
                  <ListBox x:Name="LbMgAdmins" Height="110" FontFamily="Consolas" FontSize="11"/>
                  <TextBlock x:Name="TbMgAdminNote" Foreground="#555555" FontSize="11" TextWrapping="Wrap" Margin="0,6,0,0"/>
                  <WrapPanel Margin="0,8,0,0">
                    <TextBlock Text="Name of the new admin:" VerticalAlignment="Center" Margin="0,0,6,0"/>
                    <TextBox x:Name="TbMgNewAdminName" Width="170" VerticalAlignment="Center" Margin="0,0,8,0"/>
                    <Button x:Name="BtnMgRequestAdmin" Content="Make THIS PC able to approve…" Padding="10,3"/>
                  </WrapPanel>
                  <Button x:Name="BtnMgRenewAdmin" Content="Renew my admin rights…" Padding="10,3"
                          HorizontalAlignment="Left" Margin="0,8,0,0"/>
                  <TextBox x:Name="TbMgRequestedId" IsReadOnly="True" TextWrapping="Wrap" Margin="0,6,0,0"
                           FontFamily="Consolas" FontSize="11" Visibility="Collapsed"/>
                </StackPanel>
                <StackPanel Grid.Column="1">
                  <TextBlock Text="Selected admin" FontWeight="SemiBold"/>
                  <TextBlock x:Name="TbMgAdminDetail" Foreground="#555555" FontSize="11"
                             TextWrapping="Wrap" Margin="0,2,0,8" Text="(pick an admin on the left)"/>
                  <Button x:Name="BtnMgRemoveAdmin" Content="Remove admin rights…" IsEnabled="False"
                          Padding="10,5"/>
                  <TextBlock Foreground="#888888" FontSize="10" TextWrapping="Wrap" Margin="0,6,0,0"
                             Text="The founding (bootstrap) admin can't be removed here — its authority is anchored in each node's config, not a vouch."/>
                </StackPanel>
              </Grid>
            </GroupBox>

            <!-- Replication confirmation -->
            <Border Background="#EAF3FB" BorderBrush="#B9D6EE" BorderThickness="1" CornerRadius="3" Padding="8">
              <TextBlock x:Name="TbMgReplStatus" Foreground="#264a63" TextWrapping="Wrap"
                         Text="Replication status of the last change appears here."/>
            </Border>
          </StackPanel>
        </ScrollViewer>

        <GroupBox Grid.Row="2" Header="Output" Margin="0,8,0,0">
          <TextBox x:Name="TbMgLog" Height="90" IsReadOnly="True" FontFamily="Consolas" FontSize="11"
                   VerticalScrollBarVisibility="Auto" HorizontalScrollBarVisibility="Auto"
                   TextWrapping="NoWrap" Background="#1e1e1e" Foreground="#dcdcdc"/>
        </GroupBox>
      </Grid>

      <!-- ============ Decommission / leave domain ============ -->
      <Grid x:Name="PageDecommission" Visibility="Collapsed">
        <Grid.RowDefinitions>
          <RowDefinition Height="Auto"/>
          <RowDefinition Height="*"/>
          <RowDefinition Height="150"/>
        </Grid.RowDefinitions>
        <TextBlock Grid.Row="0" FontSize="16" FontWeight="SemiBold" Foreground="#B33A00"
                   Text="Remove DDS / leave the domain on this machine"/>
        <ScrollViewer Grid.Row="1" VerticalScrollBarVisibility="Auto" Margin="0,6,0,0">
          <StackPanel Margin="0,0,10,0">
            <TextBlock Foreground="#555555" Margin="0,0,0,10" TextWrapping="Wrap"
                       Text="This wipes this machine's DDS domain identity (node key, domain files, admission cert) and stops the services, returning the machine to an un-provisioned state. Windows accounts already created on this PC are NOT deleted. Use this before uninstalling, or to re-join a different domain."/>

            <!-- Shown only while domain_key.bin is on this machine. -->
            <Border x:Name="PnlDecomKey" Visibility="Collapsed" Background="#FFF6E5"
                    BorderBrush="#E0A030" BorderThickness="1" Padding="10,8" Margin="0,0,0,12">
              <StackPanel>
                <TextBlock FontWeight="SemiBold" Text="This machine holds the domain key"/>
                <TextBlock TextWrapping="Wrap" Margin="0,4,0,0"
                           Text="Leaving deletes it here. Without it nobody can revoke a machine or make new provision bundles for this domain again, and it cannot be recreated. Save a copy first, for example on a USB stick that you keep in a safe place."/>
                <TextBlock x:Name="TbDecomKeyProtect" TextWrapping="Wrap" Margin="0,4,0,0"/>
                <Button x:Name="BtnDecomSaveKey" Content="Save a copy of the domain key..."
                        Padding="12,4" Margin="0,8,0,0" HorizontalAlignment="Left"/>
                <TextBlock x:Name="TbDecomKeyStatus" TextWrapping="Wrap" Margin="0,4,0,0" Foreground="#555555"/>
                <CheckBox x:Name="CbDecomDeleteKey" IsEnabled="False" Margin="0,8,0,0"
                          Content="The copy is in a safe place. Delete the domain key from this machine."/>
              </StackPanel>
            </Border>

            <CheckBox x:Name="CbDecomRevoke" Margin="0,0,0,4"
                      Content="Also sign a revocation of this machine, so the others can stop trusting it (recommended)"/>
            <TextBlock x:Name="TbDecomRevokeHelp" Foreground="#666666" FontSize="11" TextWrapping="Wrap" Margin="20,0,0,10"/>
            <CheckBox x:Name="CbDecomConfirm" Margin="0,0,0,10"
                      Content="I understand this wipes DDS provisioning state on this machine."/>
            <Button x:Name="BtnDecomRun" Content="Leave domain / wipe state" IsEnabled="False"
                    Padding="14,6" HorizontalAlignment="Left" Background="#F3D6C6"/>
            <TextBlock x:Name="TbDecomStatus" TextWrapping="Wrap" Margin="0,8,0,0" Foreground="#555555"/>
          </StackPanel>
        </ScrollViewer>
        <TextBox Grid.Row="2" x:Name="TbDecomLog" IsReadOnly="True" FontFamily="Consolas" FontSize="11"
                 Margin="0,10,0,0" VerticalScrollBarVisibility="Auto" HorizontalScrollBarVisibility="Auto"
                 TextWrapping="NoWrap" Background="#1e1e1e" Foreground="#dcdcdc"/>
      </Grid>

      <!-- ============ Error ============ -->
      <Grid x:Name="PageError" Visibility="Collapsed">
        <Grid.RowDefinitions>
          <RowDefinition Height="Auto"/>
          <RowDefinition Height="Auto"/>
          <RowDefinition Height="*"/>
        </Grid.RowDefinitions>
        <TextBlock Grid.Row="0" FontSize="16" FontWeight="SemiBold" Foreground="#D13438"
                   Text="Something went wrong"/>
        <StackPanel Grid.Row="1" Margin="0,8,0,12">
          <TextBlock x:Name="TbErrorMsg" TextWrapping="Wrap"/>
          <Button x:Name="BtnErrorRetry" Content="Try again" Padding="18,5" Margin="0,10,0,0"
                  HorizontalAlignment="Left" Visibility="Collapsed"/>
        </StackPanel>
        <TextBox   Grid.Row="2" x:Name="TbErrorLog" IsReadOnly="True" FontFamily="Consolas" FontSize="11"
                   VerticalScrollBarVisibility="Auto" HorizontalScrollBarVisibility="Auto"
                   TextWrapping="NoWrap" Background="#1e1e1e" Foreground="#dcdcdc"/>
      </Grid>

    </Grid>

    <!-- Footer / nav -->
    <Border Grid.Row="2" Background="#f0f0f0" BorderBrush="#cccccc" BorderThickness="0,1,0,0" Padding="14,8">
      <Grid>
        <Grid.ColumnDefinitions>
          <ColumnDefinition Width="Auto"/>
          <ColumnDefinition Width="*"/>
          <ColumnDefinition Width="Auto"/>
        </Grid.ColumnDefinitions>
        <Button Grid.Column="0" x:Name="BtnBack"   Content="Back"   Padding="18,5" Margin="0,0,8,0"/>
        <StackPanel Grid.Column="2" Orientation="Horizontal">
          <Button x:Name="BtnCancel" Content="Cancel" Padding="18,5" Margin="0,0,8,0"/>
          <Button x:Name="BtnNext"   Content="Next"   Padding="18,5"/>
        </StackPanel>
      </Grid>
    </Border>
  </Grid>
</Window>
'@

$reader = New-Object System.Xml.XmlNodeReader $xaml
$window = [Windows.Markup.XamlReader]::Load($reader)
$window.Title = "DDS Setup  -  v$DdsVersion"

# Resolve named elements
$el = @{}
$names = @(
    'HdrTitle','HdrSubtitle','HdrVersion',
    'PageWelcome','PageResume',
    'PageNewDomain_Identity','PageNewDomain_KeyProtection','PageNewDomain_Run','PageNewDomain_Done',
    'PageJoinDomain_Bundle','PageJoinDomain_Confirm','PageJoinDomain_DeviceEnroll','PageJoinDomain_Done',
    'PageEnrollUser_Explainer','PageEnrollUser_Password','PageEnrollUser_Touch','PageEnrollUser_AwaitingApproval',
    'PageHealth','PagePolicy','PageManage','PageDecommission','PageError',
    'BtnManage','BtnMgRefreshUsers','CbMgShowRevoked','LbMgUsers','TbMgUserDetail',
    'BtnMgOffboard','BtnMgMakeAdmin','BtnMgRefreshAdmins','LbMgAdmins','TbMgAdminNote','TbMgAdminDetail',
    'BtnMgRemoveAdmin','TbMgReplStatus','TbMgLog','TbMgNewAdminName','BtnMgRequestAdmin','TbMgRequestedId','BtnMgRenewAdmin',
    'PnlDecomKey','TbDecomKeyProtect','BtnDecomSaveKey','TbDecomKeyStatus','CbDecomDeleteKey',
    'CbDecomRevoke','TbDecomRevokeHelp','CbDecomConfirm','BtnDecomRun','TbDecomStatus','TbDecomLog','BtnDecommission',
    'PubBanner','TbPubStatus','BtnPubCheck','BtnPubCopyGrant','BtnPubAuthorize',
    'BtnEnrollNewPerson','TbEnrollNpStatus','CbClaimSubject','BtnLoadUsers','TbClaimSubject','TbAcctUser','TbAcctFullName','TbAcctGroups',
    'RbAcctAllDevices','RbAcctDevice','CbAcctDevice','CbAcctPwNever','BtnCreateAccount',
    'BtnApproveNewPerson','TbApproveNpStatus',
    'CbPlatform','CbTemplate','BtnFillTemplate','TbPolicyJson','BtnPublishJson','TbPolicyLog',
    'BtnUsersPolicy',
    'WelcomeDetected','TileNewDomain','TileJoinDomain','TileEnrollUser','TileUsersPolicy','TileHealth',
    'ResumeDetail','BtnResumeRestart','BtnResumeNew',
    'TbName','TbOrg','TbAdminName','CbForce','TbIdentityWarn',
    'RbFido2','RbPass',
    'Steps','TbStatus','TbLog',
    'TbDoneTitle','TbDoneAdminStatus','BtnDoneRetryAdmin','TbDoneDomainId','TbDoneDeviceUrn','TbDonePeerId','BtnDoneSaveBundle','TbDoneBundleStatus','BtnDoneTray','TbDoneBackup','TbDoneConnect',
    'DropTarget','TbDropHint','BtnJoinBrowse','TbJoinSelectedPath','TbJoinBundleSummary','TbJoinLog',
    'TbDeviceEnrollStatus','TbDeviceEnrollLog',
    'TbJoinDoneDeviceUrn','BtnJoinDoneTray','TbJoinDoneConnect',
    'TbEnrollExplain','PwBox','TbPwStatus',
    'TbTouchStatus','TbEnrollLog',
    'TbEnrollUrn','TbEnrollPollStatus',
    'DgServices','TbPipe','TbStateInv','TbLogTail','BtnRefresh','BtnTray','BtnStartAll','BtnStopAll',
    'TbHealthMsg','TbNodeStatus','TbNodeWarnings','TbApplied','DgApplied','BtnVerifyReplication','BtnHealthSaveBundle',
    'TbErrorMsg','BtnErrorRetry','TbErrorLog',
    'BtnBack','BtnNext','BtnCancel'
)
foreach ($n in $names) { $el[$n] = $window.FindName($n) }

$el.HdrVersion.Text  = "v$DdsVersion"
$el.TbAdminName.Text = $env:USERNAME

# ── Page navigation ────────────────────────────────────────────────
$script:pageStack = @()
$script:currentPage = $null

$AllPages = @(
    'PageWelcome','PageResume',
    'PageNewDomain_Identity','PageNewDomain_KeyProtection','PageNewDomain_Run','PageNewDomain_Done',
    'PageJoinDomain_Bundle','PageJoinDomain_Confirm','PageJoinDomain_DeviceEnroll','PageJoinDomain_Done',
    'PageEnrollUser_Explainer','PageEnrollUser_Password','PageEnrollUser_Touch','PageEnrollUser_AwaitingApproval',
    'PageHealth','PagePolicy','PageManage','PageDecommission','PageError'
)

# Pages that run something or report its result. "Back" never returns to one:
# the work is over, so its buttons would be dead or would start it again.
$TransientPages = @(
    'PageNewDomain_Run','PageNewDomain_Done',
    'PageJoinDomain_Confirm','PageJoinDomain_DeviceEnroll','PageJoinDomain_Done',
    'PageEnrollUser_Touch','PageEnrollUser_AwaitingApproval','PageError'
)

function Show-Page {
    param([string]$Name, [switch]$NoStack)
    foreach ($p in $AllPages) {
        if ($el[$p]) { $el[$p].Visibility = 'Collapsed' }
    }
    if (-not $el[$Name]) { Write-Host "Show-Page: unknown page '$Name'" -ForegroundColor Red; return }
    $el[$Name].Visibility = 'Visible'
    if (-not $NoStack -and $script:currentPage -and $script:currentPage -ne $Name -and
        $TransientPages -notcontains $script:currentPage) {
        $script:pageStack += $script:currentPage
    }
    $script:currentPage = $Name
    Update-NavForPage -Name $Name
}

function Pop-Page {
    if ($script:pageStack.Count -lt 1) { return }
    $prev = $script:pageStack[-1]
    $script:pageStack = @($script:pageStack | Select-Object -First ($script:pageStack.Count - 1))
    $script:currentPage = $prev
    foreach ($p in $AllPages) {
        if ($el[$p]) { $el[$p].Visibility = 'Collapsed' }
    }
    $el[$prev].Visibility = 'Visible'
    Update-NavForPage -Name $prev
}

function Return-ToPage {
    # Shows an earlier page again, with the history that led to it.
    param([string]$Name)
    $at = [Array]::IndexOf([object[]]$script:pageStack, $Name)
    if ($at -ge 0) { $script:pageStack = @($script:pageStack | Select-Object -First $at) }
    Show-Page -Name $Name -NoStack
}

function Update-NavForPage {
    param([string]$Name)
    # Defaults
    $el.BtnBack.IsEnabled   = ($script:pageStack.Count -gt 0)
    $el.BtnNext.Visibility  = 'Visible'
    $el.BtnNext.IsEnabled   = $true
    $el.BtnCancel.Content   = 'Cancel'
    $el.BtnNext.Content     = 'Next'

    switch ($Name) {
        'PageWelcome' {
            $el.HdrSubtitle.Text = 'Welcome'
            $el.BtnNext.Visibility = 'Hidden'
            $el.BtnBack.IsEnabled = $false
            $el.BtnCancel.Content = 'Close'
        }
        'PageResume' {
            $el.HdrSubtitle.Text = 'Resume previous bootstrap'
            $el.BtnNext.Visibility = 'Hidden'
            $el.BtnBack.IsEnabled = $false
            $el.BtnCancel.Content = 'Close'
        }
        'PageNewDomain_Identity'      { $el.HdrSubtitle.Text = 'Start a new DDS domain' }
        'PageNewDomain_KeyProtection' { $el.HdrSubtitle.Text = 'Start a new DDS domain' }
        'PageNewDomain_Run' {
            $el.HdrSubtitle.Text = 'Start a new DDS domain'
            $el.BtnBack.IsEnabled = $false
            $el.BtnNext.IsEnabled = $false
            $el.BtnNext.Content = 'Working...'
        }
        'PageNewDomain_Done' {
            $el.HdrSubtitle.Text = 'Start a new DDS domain'
            $el.BtnBack.IsEnabled = $false
            $el.BtnNext.Content = 'Finish'
        }
        'PageJoinDomain_Bundle' {
            $el.HdrSubtitle.Text = 'Join an existing DDS domain'
            $el.BtnNext.IsEnabled = ($script:joinBundlePath -and (Test-Path -LiteralPath $script:joinBundlePath))
        }
        'PageJoinDomain_Confirm' {
            $el.HdrSubtitle.Text = 'Join an existing DDS domain'
            $el.BtnBack.IsEnabled = $false
            $el.BtnNext.IsEnabled = $false
            $el.BtnNext.Content = 'Working...'
        }
        'PageJoinDomain_DeviceEnroll' {
            $el.HdrSubtitle.Text = 'Join an existing DDS domain'
            $el.BtnBack.IsEnabled = $false
            $el.BtnNext.IsEnabled = $false
            $el.BtnNext.Content = 'Working...'
        }
        'PageJoinDomain_Done' {
            $el.HdrSubtitle.Text = 'Join an existing DDS domain'
            $el.BtnBack.IsEnabled = $false
            $el.BtnNext.Content = 'Finish'
        }
        'PageEnrollUser_Explainer' {
            $el.HdrSubtitle.Text = 'Set up passwordless sign-in'
            Set-EnrollExplainerText
            $el.BtnNext.IsEnabled = -not $ElevatedAsOther
        }
        'PageEnrollUser_Password'  { $el.HdrSubtitle.Text = 'Set up passwordless sign-in' }
        'PageEnrollUser_Touch' {
            $el.HdrSubtitle.Text = 'Set up passwordless sign-in'
            $el.BtnBack.IsEnabled = $false
            $el.BtnNext.IsEnabled = $false
            $el.BtnNext.Content = 'Working...'
        }
        'PageEnrollUser_AwaitingApproval' {
            $el.HdrSubtitle.Text = 'Set up passwordless sign-in'
            $el.BtnBack.IsEnabled = $false
            $el.BtnNext.Content = 'Finish'
        }
        'PageHealth' {
            $el.HdrSubtitle.Text = 'Service status'
            $el.BtnNext.Visibility = 'Hidden'
            $el.BtnBack.IsEnabled = $false
            $el.BtnCancel.Content = 'Close'
            $el.TbHealthMsg.Text = ''
            # Only a PC with the domain key can renew and hand out a bundle.
            $el.BtnHealthSaveBundle.Visibility = if (Test-Path $DomainKeyFile) { 'Visible' } else { 'Collapsed' }
        }
        'PagePolicy' {
            $el.HdrSubtitle.Text = 'Users & Policy'
            $el.BtnNext.Visibility = 'Hidden'
            # Back returns to Health when we came from there; otherwise Close.
            $el.BtnBack.IsEnabled = ($script:pageStack.Count -gt 0)
            $el.BtnCancel.Content = 'Close'
            # Refresh live state on entry (publisher authorization + user list).
            Enter-PolicyPage
        }
        'PageManage' {
            $el.HdrSubtitle.Text = 'Manage people & admins'
            $el.BtnNext.Visibility = 'Hidden'
            $el.BtnBack.IsEnabled = ($script:pageStack.Count -gt 0)
            $el.BtnCancel.Content = 'Close'
            Enter-ManagePage
        }
        'PageDecommission' {
            $el.HdrSubtitle.Text = 'Leave domain'
            $el.BtnNext.Visibility = 'Hidden'
            $el.BtnBack.IsEnabled = ($script:pageStack.Count -gt 0)
            $el.BtnCancel.Content = 'Close'
            Enter-DecomPage
        }
        'PageError' {
            $el.HdrSubtitle.Text = 'Error'
            $el.BtnNext.Visibility = 'Hidden'
            $el.BtnCancel.Content = 'Close'
        }
    }
}

# ── Bootstrap step model (re-used from Branch A) ──────────────────
$stepDefs = @(
    @{ Idx=1; Label="Create domain (init-domain)" }
    @{ Idx=2; Label="Generate provision bundle" }
    @{ Idx=3; Label="Generate node libp2p identity" }
    @{ Idx=4; Label="Self-admit this node" }
    @{ Idx=5; Label="Write node configuration" }
    @{ Idx=6; Label="Start DdsNode service + wait for pipe" }
    @{ Idx=7; Label="Enroll device via /v1/enroll/device" }
    @{ Idx=8; Label="Stamp DeviceUrn into appsettings.json" }
    @{ Idx=9; Label="Start DdsAuthBridge + DdsPolicyAgent" }
)
$stepItems = New-Object System.Collections.ObjectModel.ObservableCollection[Object]
function Reset-Steps {
    $stepItems.Clear()
    foreach ($s in $stepDefs) {
        $stepItems.Add([pscustomobject]@{
            Idx   = $s.Idx
            Label = ("[{0}/9] {1}" -f $s.Idx, $s.Label)
            Icon  = [char]0x25CB
            Color = '#666666'
        })
    }
}
function Mark-Step {
    param([int]$Idx, [string]$State)
    for ($i = 0; $i -lt $stepItems.Count; $i++) {
        if ($stepItems[$i].Idx -eq $Idx) {
            switch ($State) {
                'running' { $stepItems[$i] = [pscustomobject]@{ Idx=$Idx; Label=$stepItems[$i].Label; Icon=[char]0x25B6; Color='#0078d4' } }
                'ok'      { $stepItems[$i] = [pscustomobject]@{ Idx=$Idx; Label=$stepItems[$i].Label; Icon=[char]0x2714; Color='#107C10' } }
                'fail'    { $stepItems[$i] = [pscustomobject]@{ Idx=$Idx; Label=$stepItems[$i].Label; Icon=[char]0x2716; Color='#D13438' } }
            }
            return
        }
    }
}
$el.Steps.ItemsSource = $stepItems
Reset-Steps

# ── Helpers ───────────────────────────────────────────────────────
function Append-Log    { param($T,[string]$line) $T.AppendText($line + "`r`n"); $T.ScrollToEnd() }
function ConvertTo-Brush { param([string]$Color) [Windows.Media.BrushConverter]::new().ConvertFromString($Color) }
function Set-Status    { param([string]$msg, [string]$color='#000000')
    $el.TbStatus.Text = $msg
    $el.TbStatus.Foreground = ConvertTo-Brush $color
}
$script:errorRetry = $null
function Set-Error     {
    # $Retry is what the "Try again" button does; without it there is none.
    param([string]$Message, [string]$Detail='', [scriptblock]$Retry=$null)
    $script:errorRetry = $Retry
    $el.BtnErrorRetry.Visibility = if ($Retry) { 'Visible' } else { 'Collapsed' }
    $el.TbErrorMsg.Text = $Message
    $el.TbErrorLog.Text = $Detail
    Show-Page -Name 'PageError'
}

function Start-PayloadWindow {
    # Runs a script text in its own, visible console window: dds-node needs a
    # real console for the security-key touch and the passphrase prompt.
    # -EncodedCommand, because -Command mangles a multi-line quoted payload.
    param([string]$Template, [hashtable]$Values)
    $payload = Expand-Payload -Template $Template -Values $Values
    $cmd = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($payload))
    $process = Start-Process -FilePath $PowerShellExe -PassThru `
        -ArgumentList (Join-ProcessArguments @('-NoProfile','-ExecutionPolicy','Bypass','-EncodedCommand', $cmd))
    # Windows PowerShell 5.1 only keeps the ExitCode of a process whose
    # handle was read while it ran.
    try { $null = $process.Handle } catch { Write-Host "No handle for PID $($process.Id)" }
    return $process
}

function Start-HiddenScript {
    # Runs one of our setup scripts without a window; its output goes to
    # $LogPath, as UTF-16 (Tee-Object of Windows PowerShell 5.1). The exit
    # code must be passed on: a pipeline that ends in Tee-Object counts as
    # successful whatever the script did. $LASTEXITCODE is set first, here and
    # in the windows below: it stays empty, which counts as 0, when the program
    # could not be started.
    param([string]$Script, [string]$Switches = '', [string]$LogPath)
    $template = @'
$global:LASTEXITCODE = 1
& '__SCRIPT__' __SWITCHES__ -InstallRoot '__INSTALL__' -DataRoot '__DATA__' *>&1 | ForEach-Object { "$_" } | Tee-Object -FilePath '__LOG__'
exit $LASTEXITCODE
'@
    $payload = Expand-Payload -Template $template.Replace('__SWITCHES__', $Switches) `
        -Values @{ SCRIPT = $Script; INSTALL = $InstallRoot; DATA = $DataRoot; LOG = $LogPath }
    $psi = New-Object Diagnostics.ProcessStartInfo
    $psi.FileName  = $PowerShellExe
    $psi.Arguments = Join-ProcessArguments @('-NoProfile','-ExecutionPolicy','Bypass','-EncodedCommand',
        [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($payload)))
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow  = $true
    return [Diagnostics.Process]::Start($psi)
}

function Stop-ProcessTree {
    # A script window runs dds-node as its child, which would live on.
    param($Process)
    if (-not $Process -or $Process.HasExited) { return }
    & "$env:WINDIR\System32\taskkill.exe" /PID $Process.Id /T /F | Out-Null
    [void]$Process.WaitForExit(3000)
}

function New-ChildResultPath {
    return (Join-Path $env:TEMP ("dds-console-child-{0}.json" -f [Guid]::NewGuid().ToString('N')))
}

# ── Wizard journal (bulletproofing) ───────────────────────────────
# Every multi-step lifecycle flow writes a small JSON journal to
# $DataRoot\wizard-journal\<flow>.json recording the step it reached and
# the identifiers (URNs, JTIs) it produced. Two things fall out of this:
#   1. If the console crashes or is closed mid-flow, the NEXT launch can
#      detect the half-finished journal and offer to resume/verify rather
#      than leaving the operator guessing.
#   2. Each flow re-reads its journal before acting, so a repeated action
#      is idempotent (e.g. "already approved this subject — skip the
#      touch, go straight to confirm").
$JournalDir = Join-Path $DataRoot 'wizard-journal'

function Get-JournalPath { param([string]$Flow) Join-Path $JournalDir ("{0}.json" -f $Flow) }

function Write-Journal {
    param([string]$Flow, [hashtable]$State)
    try {
        if (-not (Test-Path $JournalDir)) { New-Item -ItemType Directory -Force -Path $JournalDir | Out-Null }
        $State['flow']       = $Flow
        $State['updated_at'] = (Get-Date).ToString('o')
        $path = Get-JournalPath $Flow
        # Write to a temp sibling then move, so a crash mid-write can't
        # leave a truncated journal that fails to parse on resume.
        $tmp = "$path.tmp"
        ($State | ConvertTo-Json -Depth 8) | Set-Content -LiteralPath $tmp -Encoding UTF8
        Move-Item -LiteralPath $tmp -Destination $path -Force
    } catch {
        # Journaling is best-effort telemetry, never fail the flow on it.
        Write-Host "journal write failed ($Flow): $($_.Exception.Message)" -ForegroundColor DarkYellow
    }
}

function Read-Journal {
    param([string]$Flow)
    $path = Get-JournalPath $Flow
    if (-not (Test-Path $path)) { return $null }
    try { return (Get-Content -LiteralPath $path -Raw | ConvertFrom-Json) } catch { return $null }
}

function Clear-Journal {
    param([string]$Flow)
    $path = Get-JournalPath $Flow
    if (Test-Path $path) { try { Remove-Item -Force -LiteralPath $path } catch { } }
}

# ── Peer replication confirmation ─────────────────────────────────
# After any publish (create account, approve, offboard, add/remove
# admin), confirm the change actually replicated by asking a connected
# peer whether it holds the token(s) we just minted. Rides the node's
# GET /v1/replication/confirm endpoint (which probes peers over the
# existing anti-entropy sync protocol). Returns a pscustomobject:
#   Reached   = [bool] the endpoint answered
#   Peers     = [int]  admitted+connected peers the node could ask
#   Confirmed = [string[]] JTIs proven present on >=1 peer
#   Pending   = [string[]] JTIs asked-about but not yet confirmed
#   Message   = human summary for the UI
# NOTE: runs synchronously on the WPF UI thread (like the other ceremony
# steps), so the window is unresponsive while it polls. The node's probe
# endpoint self-caps at ~8-12s per call, and the retry defaults are kept
# low so an explicit admin action blocks for at most a few seconds in the
# common (LAN, sub-second sync) case. Callers on a hot path (page-open
# resume) pass -Retries 1 to bound it to a single probe.
function Confirm-Replication {
    param([string[]]$Jtis, [int]$Retries = 3, [int]$DelayMs = 1000)
    $jtis = @($Jtis | Where-Object { $_ }) | Select-Object -Unique
    if (-not $jtis -or $jtis.Count -eq 0) {
        return [pscustomobject]@{ Reached=$false; Peers=0; Confirmed=@(); Pending=@(); Message='(nothing to confirm)' }
    }
    $query = ($jtis -join ',')
    $lastPeers = 0
    for ($attempt = 1; $attempt -le [Math]::Max(1,$Retries); $attempt++) {
        try {
            $body = Invoke-DdsNodeGet -Path ("/v1/replication/confirm?jtis={0}" -f $query)
            $obj  = $body | ConvertFrom-Json
            # A non-200 (503 channel-closed, 504 timeout, 400) returns a
            # JSON error body with no admitted_connected field. Under
            # Set-StrictMode -Version Latest, reading the missing property
            # would throw and be misreported as "endpoint unreachable", so
            # detect the error shape explicitly (mirrors Refresh-PublisherStatus).
            $props = @($obj.PSObject.Properties.Name)
            if ($props -notcontains 'admitted_connected') {
                $why = ConvertTo-FriendlyDdsError $body
                # A node error is not a transport failure; report it and
                # stop (retrying won't change a shutting-down/starved node).
                return [pscustomobject]@{ Reached=$true; Peers=0; Confirmed=@(); Pending=$jtis;
                    Message=("The change is saved on this PC and will still reach the other nodes, but that could not be checked now. {0}" -f $why) }
            }
            $peers = [int]$obj.admitted_connected
            $lastPeers = $peers
            $confirmed = @(); if ($props -contains 'confirmed_jtis' -and $obj.confirmed_jtis) { $confirmed = @($obj.confirmed_jtis) }
            $pending = @($jtis | Where-Object { $confirmed -notcontains $_ })
            if ($peers -eq 0) {
                return [pscustomobject]@{ Reached=$true; Peers=0; Confirmed=@(); Pending=$jtis;
                    Message='No other nodes are connected right now, so replication could not be confirmed. The change is saved on THIS node and will sync when a peer connects.' }
            }
            if ($pending.Count -eq 0) {
                return [pscustomobject]@{ Reached=$true; Peers=$peers; Confirmed=$confirmed; Pending=@();
                    Message=(Get-ReplicationConfirmedText -Peers $peers) }
            }
            # Some still pending — peers are online but haven't caught up
            # yet; wait a beat and re-probe (sync fires within ~60s but is
            # usually far faster).
            if ($attempt -lt $Retries) { Start-Sleep -Milliseconds $DelayMs }
        } catch {
            if ($attempt -lt $Retries) { Start-Sleep -Milliseconds $DelayMs }
            else {
                return [pscustomobject]@{ Reached=$false; Peers=0; Confirmed=@(); Pending=$jtis;
                    Message=("Could not check whether other nodes have the change. {0}" -f (ConvertTo-FriendlyDdsError $_.Exception.Message)) }
            }
        }
    }
    return [pscustomobject]@{ Reached=$true; Peers=$lastPeers; Confirmed=@(); Pending=$jtis;
        Message=("Peers are connected but have not confirmed the change yet (still replicating). It should converge within a minute.") }
}

# ── Branch A: bootstrap orchestration ─────────────────────────────
$script:bootstrapProcess  = $null
$script:bootstrapLogPath  = $null
$script:bootstrapTailPos  = 0
$script:bootstrapTimer    = $null
$script:bootstrapSawComplete = $false

function Stop-BootstrapTail {
    if ($script:bootstrapTimer) { $script:bootstrapTimer.Stop(); $script:bootstrapTimer = $null }
}

function Read-BootstrapLog {
    param([switch]$Final)
    $new = Read-NewLogLines -Path $script:bootstrapLogPath -Position $script:bootstrapTailPos -Final:$Final
    $script:bootstrapTailPos = $new.Position
    foreach ($line in $new.Lines) {
        Append-Log $el.TbLog $line
        # Prefer the unambiguous machine marker if present.
        if ($line -match '^##DDS-STEP## (\d)/9' -or $line -match '\[(\d)/9\]') {
            $idx = [int]$Matches[1]
            if ($idx -gt 1) { Mark-Step -Idx ($idx - 1) -State 'ok' }
            Mark-Step -Idx $idx -State 'running'
        }
        if ($line -like '*Bootstrap Complete*') {
            Mark-Step -Idx 9 -State 'ok'
            $script:bootstrapSawComplete = $true
            Set-Status "The domain is created. Press Enter in the bootstrap window to close it and continue here." '#107C10'
        }
        if ($line -like '*Bootstrap FAILED*' -or $line -like 'Error:*') {
            for ($i = $stepItems.Count - 1; $i -ge 0; $i--) {
                if ($stepItems[$i].Color -eq '#0078d4') {
                    Mark-Step -Idx $stepItems[$i].Idx -State 'fail'; break
                }
            }
        }
    }
}

function Tick-BootstrapTail {
    if (-not $script:bootstrapTimer) { return }
    Read-BootstrapLog
    # Check on every tick: the window can also be closed without writing
    # another line, or before there is any log at all.
    if (-not $script:bootstrapProcess -or -not $script:bootstrapProcess.HasExited) { return }
    Stop-BootstrapTail
    Read-BootstrapLog -Final
    Complete-Bootstrap -ExitCode $script:bootstrapProcess.ExitCode
}

function Complete-Bootstrap {
    param($ExitCode)
    switch (Get-BootstrapOutcome -ExitCode $ExitCode -SawComplete $script:bootstrapSawComplete) {
        'Success' {
            for ($i = 0; $i -lt $stepItems.Count; $i++) {
                if ($stepItems[$i].Color -eq '#0078d4') { Mark-Step -Idx $stepItems[$i].Idx -State 'ok' }
            }
            Run-AdminSetupStep
        }
        'Cancelled' {
            $el.TbIdentityWarn.Text = 'Cancelled. Nothing on this PC was changed.'
            Return-ToPage 'PageNewDomain_Identity'
        }
        default {
            $why = Get-ChildFailureText -What 'The domain was not created.' -ExitCode $ExitCode `
                -Reason (Get-LastErrorLine $el.TbLog.Text) -Advice "Fix this, then click 'Try again'."
            Set-Status 'The domain was not created.' '#D13438'
            Set-Error -Message $why -Detail $el.TbLog.Text -Retry { Return-ToPage 'PageNewDomain_Identity' }
        }
    }
}

# ── Branch A: admin setup (runs immediately after a successful bootstrap) ──
# C-2 security gate: dds-node refuses POST /v1/admin/setup until the
# operator has bootstrapped AND the .bootstrap sentinel exists (created by
# Bootstrap-DdsDomain.ps1's final step). Historically the wizard just told
# the operator to "launch the tray agent to enroll users" and left admin
# creation as a separate, easy-to-forget manual step — so a freshly
# bootstrapped domain had no admin and Admin Setup silently refused
# client-side (see AUDIT-2026-07-19). Run it here instead, automatically,
# via dds-enroll-user.exe --admin-setup -- same NDJSON/log-tail pattern as
# Authorize/Approve/New Person above (Read-AuthLog et al.), no MessageBox
# popups.
$script:adminSetupProc  = $null
$script:adminSetupTimer = $null
$script:adminSetupLog   = ''
$script:adminSetupPos   = 0
$script:adminSetupOk    = $false
# What the Done page shows; see Get-DonePageModel for the values.
$script:adminState      = 'working'
$script:adminReason     = ''
$script:adminWarning    = ''
$script:resealState     = 'none'

function Test-HasBootstrapAdmin {
    # admin_setup writes the administrator's URN into node.toml.
    return [bool](Get-TomlString -Path $NodeConfigFile -Key 'bootstrap_admin_urn')
}

function Update-DonePage {
    $m = Get-DonePageModel -Admin $script:adminState -Reason $script:adminReason -Reseal $script:resealState -Warning $script:adminWarning
    $el.TbDoneTitle.Text             = $m.Title
    $el.TbDoneTitle.Foreground       = ConvertTo-Brush $m.Color
    $el.TbDoneAdminStatus.Text       = $m.AdminText
    $el.BtnDoneRetryAdmin.Visibility = if ($m.ShowRetry) { 'Visible' } else { 'Collapsed' }
    $el.BtnDoneRetryAdmin.IsEnabled  = $m.CanRetry
    $el.BtnDoneSaveBundle.IsEnabled  = $m.CanSaveBundle
    $el.TbDoneBundleStatus.Text       = $m.BundleText
    $el.TbDoneBundleStatus.Foreground = ConvertTo-Brush '#000000'
}

function Stop-AdminSetupWait {
    if ($script:adminSetupTimer) { $script:adminSetupTimer.Stop(); $script:adminSetupTimer = $null }
}

function Finish-NewDomainWizard {
    # Read bootstrap.env to populate the Done page.
    $bsEnv = Join-Path $DataRoot 'bootstrap.env'
    if (Test-Path $bsEnv) {
        $envLines = Get-Content $bsEnv
        foreach ($ln in $envLines) {
            if ($ln -match '^DOMAIN_ID=(.+)$')   { $el.TbDoneDomainId.Text   = "Domain ID:  $($Matches[1])" }
            if ($ln -match '^DEVICE_URN=(.+)$')  { $el.TbDoneDeviceUrn.Text  = "Device URN: $($Matches[1])" }
            if ($ln -match '^PEER_ID=(.+)$')     { $el.TbDonePeerId.Text     = "Peer ID:    $($Matches[1])" }
        }
    }
    $el.TbDoneBackup.Text = Get-DomainBackupText -NodeData $NodeData -SecurityKey (-not $el.RbPass.IsChecked)
    Show-Page -Name 'PageNewDomain_Done'
    Update-DonePage
    Update-ConnectionHint -Now
}

# Drain any newly-written NDJSON lines from the admin-setup log. Factored
# out so the exit branch can drain ONE more time after the process has
# exited (same race note as Read-AuthLog / Tick-AuthorizeMachine).
function Read-AdminSetupLog {
    param([switch]$Final)
    $new = Read-NdjsonLog -Path $script:adminSetupLog -Position $script:adminSetupPos -Final:$Final
    $script:adminSetupPos = $new.Position
    foreach ($obj in $new.Events) {
        switch (Get-DdsProp $obj 'phase' '') {
            'touch_prompt'       { Set-Status "Touch your FIDO2 key now to register the first admin..." '#0078d4' }
            'credential_created' { Set-Status "Key registered; submitting admin setup..." '#0078d4' }
            'admin_created'      { $script:adminSetupOk = $true; Append-Log $el.TbLog "[Console] Admin account created: $(Get-DdsProp $obj 'urn' '')" }
            'warning'            {
                $script:adminWarning = [string](Get-DdsProp $obj 'message' '')
                Append-Log $el.TbLog "[Console] Admin setup warning: $script:adminWarning"
            }
            'error'              {
                $script:adminReason = ConvertTo-FriendlyDdsError (Get-DdsProp $obj 'message' '')
                Append-Log $el.TbLog "[Console] Admin setup error ($(Get-DdsProp $obj 'at' '')): $script:adminReason"
            }
        }
    }
}

function Tick-AdminSetupWait {
    if (-not $script:adminSetupTimer) { return }
    Read-AdminSetupLog
    if (-not $script:adminSetupProc -or -not $script:adminSetupProc.HasExited) { return }
    # Race fix (see Tick-AuthorizeMachine): the exe can flush its terminal
    # line and exit back-to-back, landing between a drain and this
    # HasExited check. One final drain guarantees the last line is read.
    Read-AdminSetupLog -Final
    Stop-AdminSetupWait
    if (Test-HasBootstrapAdmin) { $script:adminSetupOk = $true }
    if ($script:adminSetupOk) {
        $script:adminState = 'ok'
        Set-Status "Bootstrap and admin setup completed successfully." '#107C10'
        # **C-4 / FIX 2** — admin_setup has just persisted bootstrap_admin_urn
        # into node.toml (dds-node service.rs persist_trusted_roots). Re-seal
        # the provision bundle NOW, while the operator is still present from
        # the admin-setup touch, so any node that later joins from this bundle
        # gets a working trust anchor instead of trusted_roots = []. The reseed
        # reads the URN straight out of node.toml via --config, so nothing here
        # parses it. On exit 0 it sets $script:provisionBundleSeeded, so the
        # later "Save provision bundle..." step won't prompt for the domain key
        # again. Guarded so it fires at most once and only while the domain
        # signing key is still on this box.
        $domainKeyPath = $DomainKeyFile
        if (-not $script:provisionBundleSeeded -and (Test-Path $domainKeyPath)) {
            Append-Log $el.TbLog "[Console] Adding the administrator to the provision bundle - touch the domain security key (or type the domain passphrase) in the new window..."
            $script:resealState = 'running'
            Invoke-ProvisionBundleReseed -OnDone {
                param($code, $reason)
                $script:resealState = if ($code -eq 0) { 'ok' } else { 'failed' }
                Append-Log $el.TbLog "[Console] Provision bundle update: $script:resealState $reason"
                Update-DonePage
            }
        }
    } else {
        $script:adminState = 'failed'
        Set-Status "The domain is created, but it has no administrator yet." '#B35C00'
    }
    if ($script:adminSetupLog -and (Test-Path $script:adminSetupLog)) { Remove-Item -Force -ErrorAction SilentlyContinue $script:adminSetupLog }
    Finish-NewDomainWizard
}

function Run-AdminSetupStep {
    $script:adminState   = 'working'
    $script:adminReason  = ''
    $script:adminWarning = ''
    $script:resealState  = 'none'
    if (-not (Test-Path $EnrollUserBin)) {
        $script:adminState  = 'failed'
        $script:adminReason = 'dds-enroll-user.exe is missing. Reinstall the DDS MSI.'
        Append-Log $el.TbLog "[Console] $EnrollUserBin not found."
        Finish-NewDomainWizard
        return
    }
    $script:adminSetupLog = Join-Path $env:TEMP ("dds-admin-setup-{0:yyyyMMdd-HHmmss-fff}.log" -f (Get-Date))
    $script:adminSetupPos = 0
    $script:adminSetupOk  = $false
    Set-Status "Bootstrap complete. Registering the first admin - touch your FIDO2 key when prompted..." '#0078d4'
    Update-DonePage
    Append-Log $el.TbLog "[Console] Launching admin setup ($EnrollUserBin --admin-setup)..."
    # The name is for the lists that people see; without one it is "DDS Administrator".
    $setupArgs = @('--admin-setup')
    $adminName = ([string]$el.TbAdminName.Text).Trim()
    if ($adminName) { $setupArgs += @('--label', $adminName) }
    try {
        $script:adminSetupProc = Start-Process -FilePath $EnrollUserBin -ArgumentList (Join-ProcessArguments $setupArgs) `
            -RedirectStandardOutput $script:adminSetupLog -NoNewWindow -PassThru
        # See Start-AuthorizeMachine: retain .Handle so ExitCode reads back
        # on Windows PowerShell 5.1 after the child exits.
        try { $null = $script:adminSetupProc.Handle } catch { }
    } catch {
        $script:adminState  = 'failed'
        $script:adminReason = "The registration could not be started: $($_.Exception.Message)"
        Append-Log $el.TbLog "[Console] $script:adminReason"
        Finish-NewDomainWizard
        return
    }
    $script:adminSetupTimer = New-Object System.Windows.Threading.DispatcherTimer
    $script:adminSetupTimer.Interval = [TimeSpan]::FromMilliseconds(500)
    $script:adminSetupTimer.Add_Tick({ Tick-AdminSetupWait })
    $script:adminSetupTimer.Start()
}

function Run-Bootstrap {
    if (-not (Test-Path $BootstrapScript)) {
        Set-Error -Message "Bootstrap-DdsDomain.ps1 not found at $BootstrapScript. Reinstall the MSI."
        return
    }
    if ([string]::IsNullOrWhiteSpace($el.TbName.Text)) {
        $el.TbIdentityWarn.Text = "Domain name is required."
        Show-Page -Name 'PageNewDomain_Identity' -NoStack
        return
    }
    if ([string]::IsNullOrWhiteSpace($el.TbOrg.Text)) {
        $el.TbIdentityWarn.Text = "Org tag is required."
        Show-Page -Name 'PageNewDomain_Identity' -NoStack
        return
    }
    $problem = "$(Test-DomainText $el.TbName.Text 'The domain name') $(Test-DomainText $el.TbOrg.Text 'The org tag')".Trim()
    if ($problem) {
        $el.TbIdentityWarn.Text = $problem
        Show-Page -Name 'PageNewDomain_Identity' -NoStack
        return
    }

    # "Wipe any existing state" covers this machine's own state. The domain
    # key of an existing domain needs its own yes (see Confirm-DomainKeyRemoval);
    # with the box off, the bootstrap window asks for both itself.
    $deleteKey = $false
    if ($el.CbForce.IsChecked) {
        $deleteKey = Test-Path -LiteralPath (Join-Path $NodeData 'domain_key.bin')
        $why = Confirm-DomainKeyRemoval | Select-Object -Last 1
        if ($why -cne '') {
            $el.TbIdentityWarn.Text = $why
            Show-Page -Name 'PageNewDomain_Identity' -NoStack
            return
        }
    }
    $el.TbIdentityWarn.Text = ''

    Stop-AdminSetupWait
    $script:provisionBundleSeeded = $false
    $script:bundleFingerprint     = ''
    $script:bootstrapSawComplete  = $false
    $el.TbIdentityWarn.Text = ''
    Show-Page -Name 'PageNewDomain_Run'
    $el.TbLog.Clear()
    Reset-Steps
    Set-Status "Follow the steps in the bootstrap window that opened." '#0078d4'

    $script:bootstrapLogPath = Join-Path $env:TEMP ("dds-bootstrap-console-{0:yyyyMMdd-HHmmss-fff}.log" -f (Get-Date))
    $script:bootstrapTailPos = 0
    $env:DDS_BOOTSTRAP_TRANSCRIPT = $script:bootstrapLogPath

    $bootstrapArgs = @(
        '-NoProfile','-ExecutionPolicy','Bypass',
        '-File',    $BootstrapScript,
        '-Name',    $el.TbName.Text.Trim(),
        '-OrgHash', $el.TbOrg.Text.Trim()
    )
    if ($el.RbPass.IsChecked)  { $bootstrapArgs += '-NoFido2' }
    if ($el.CbForce.IsChecked) { $bootstrapArgs += '-Force' }
    if ($deleteKey)            { $bootstrapArgs += '-DeleteDomainKey' }

    $script:bootstrapProcess = Start-Process -FilePath $PowerShellExe -ArgumentList (Join-ProcessArguments $bootstrapArgs) -PassThru
    # See Start-PayloadWindow.
    try { $null = $script:bootstrapProcess.Handle } catch { Write-Host 'No handle for the bootstrap window' }

    Append-Log $el.TbLog "[Console] Bootstrap window launched (PID $($script:bootstrapProcess.Id))."
    Append-Log $el.TbLog "[Console] Transcript: $script:bootstrapLogPath"
    Append-Log $el.TbLog "[Console] Tailing for progress..."

    $script:bootstrapTimer = New-Object System.Windows.Threading.DispatcherTimer
    $script:bootstrapTimer.Interval = [TimeSpan]::FromMilliseconds(700)
    $script:bootstrapTimer.Add_Tick({ Tick-BootstrapTail })
    $script:bootstrapTimer.Start()
}

function Set-BundleStatus {
    # "Save provision bundle..." is on the Done page and on Service status.
    param([string]$Text, [string]$Color = '#555555')
    foreach ($label in @($el.TbDoneBundleStatus, $el.TbHealthMsg)) {
        $label.Text = $Text
        $label.Foreground = ConvertTo-Brush $Color
    }
}

function Save-ProvisionBundleCopy {
    # **C-4 round 2 (security review)** — $Warning carries a caller's caveat
    # about the bundle into the FINAL status message instead of letting a
    # bare "Saved to X" overwrite it the instant Copy-Item succeeds.
    param([string]$Warning = '')
    $dlg = New-Object Microsoft.Win32.SaveFileDialog
    $dlg.Title = "Save DDS provision bundle"
    $dlg.FileName = "provision.dds"
    $dlg.Filter = "DDS Provision Bundle (*.dds)|*.dds|All files (*.*)|*.*"
    $dlg.OverwritePrompt = $true
    if (-not $dlg.ShowDialog($window)) { Set-BundleStatus 'The bundle was not saved.'; return }
    try {
        Copy-Item -LiteralPath $ProvisionBundle -Destination $dlg.FileName -Force
    } catch {
        Set-BundleStatus "The bundle could not be saved: $($_.Exception.Message)" '#D13438'
        return
    }
    $text = "Saved to $($dlg.FileName)."
    if ($script:bundleFingerprint) {
        $text += " Fingerprint: $script:bundleFingerprint. Give it to the person who joins the new PC, separately from the file; they must compare it."
    }
    if ($Warning) { Set-BundleStatus "$text $Warning" '#D13438' }
    else          { Set-BundleStatus $text '#107C10' }
}

# **C-4** — tracks whether $ProvisionBundle already carries the current
# bootstrap_admin_urn seed, so clicking "Save provision bundle..." more
# than once in a session doesn't re-prompt for the domain key every time.
$script:provisionBundleSeeded = $false
# Printed by dds-node when it (re)creates the bundle; '' = not known.
$script:bundleFingerprint     = ''
$script:saveBundleResult      = ''
$script:saveBundleProcess     = $null
$script:saveBundleTimer       = $null
# Completion callback for the in-flight Invoke-ProvisionBundleReseed run.
# Held at $script: scope because the DispatcherTimer tick fires AFTER
# Invoke-ProvisionBundleReseed has already returned, so that function's
# local scope (and any $OnDone parameter living in it) is gone by then —
# the handler can only reach $script:/global-scoped state (like $el).
$script:saveBundleOnDone      = $null

# **C-4 / FIX 2** — Re-seal $ProvisionBundle so it embeds the domain's
# bootstrap_admin_urn trust anchor, then invoke $OnDone with the child's
# exit code and, on failure, the reason. Shared by two call sites:
#   (1) Tick-AdminSetupWait, automatically, the instant admin_setup writes
#       the URN into node.toml (best UX: the operator is still present from
#       the admin-setup touch); and
#   (2) Run-NewDomainSaveBundle, lazily, if an operator exports a bundle
#       before that automatic reseed has run.
# The bundle is re-created with --config <node.toml> (NOT
# --bootstrap-admin-urn): dds-node's create_bundle reads bootstrap_admin_urn
# straight back out of the node's own config, which admin_setup has already
# populated, so the console never has to parse or forward the URN itself.
# Unwrapping the domain key to re-sign costs one FIDO2 touch / domain
# passphrase, so both callers gate this behind -not $provisionBundleSeeded
# and a domain_key.bin presence check. On exit 0 sets
# $script:provisionBundleSeeded = $true so the other call site skips its
# own prompt.
function Invoke-ProvisionBundleReseed {
    param([scriptblock]$OnDone)
    $script:saveBundleOnDone = $OnDone

    # The org hash comes from node.toml: the text box of the "new domain" page
    # only holds it right after the bootstrap.
    $script:saveBundleResult  = New-ChildResultPath
    $script:saveBundleProcess = Start-PayloadWindow -Template @'
. '__LOGIC__'
$global:LASTEXITCODE = 1
& '__NODEBIN__' create-provision-bundle --dir '__DIR__' --org '__ORG__' --out '__OUT__' --config '__CFG__'
$code = $LASTEXITCODE
try { Save-ChildResult -Path '__RESULT__' -ExitCode $code } catch { Write-Host $_ }
Write-Host ''
if ($code -eq 0) {
    Write-Host '=== Bundle updated ===' -ForegroundColor Green
    Write-Host 'Write down the fingerprint above. Whoever joins a PC with this bundle must compare it.'
} else { Write-Host '=== The bundle was NOT updated. The reason is above. ===' -ForegroundColor Red }
Read-Host 'Press Enter to close'
exit $code
'@ -Values @{
        LOGIC   = $SetupLogicScript
        NODEBIN = $NodeBin
        DIR     = $NodeData
        ORG     = (Get-TomlString -Path $NodeConfigFile -Key 'org_hash')
        OUT     = $ProvisionBundle
        CFG     = $NodeConfigFile
        RESULT  = $script:saveBundleResult
    }

    $script:saveBundleTimer = New-Object System.Windows.Threading.DispatcherTimer
    $script:saveBundleTimer.Interval = [TimeSpan]::FromMilliseconds(700)
    $script:saveBundleTimer.Add_Tick({
        if ($script:saveBundleTimer -and $script:saveBundleProcess.HasExited) {
            $script:saveBundleTimer.Stop(); $script:saveBundleTimer = $null
            $child = Get-ChildOutcome -Process $script:saveBundleProcess -Path $script:saveBundleResult
            if ($child.Code -eq 0) {
                $script:provisionBundleSeeded = $true
                $script:bundleFingerprint     = $child.Fingerprint
            }
            $cb = $script:saveBundleOnDone
            $script:saveBundleOnDone = $null
            if ($cb) { & $cb $child.Code $child.Error }
        }
    })
    $script:saveBundleTimer.Start()
}

function Run-NewDomainSaveBundle {
    # **C-4** — a bundle created before admin_setup ran (the normal
    # case: Bootstrap-DdsDomain.ps1 creates it in step 2, long before
    # any admin exists) permanently seeded every node that later joined
    # from it with trusted_roots = [] -- no amount of gossip ever fixed
    # that, because the bootstrap admin's own trust anchor is
    # established purely locally and is never itself gossip-replicable
    # by design. So it is never handed out without an administrator, and
    # it is regenerated with that URN embedded BEFORE it is handed out.
    # Costs one more FIDO2/passphrase touch to re-sign with the domain
    # key -- paid only when an operator actually exports a bundle, not on
    # every bootstrap.
    $action = Get-BundleExportAction -HasBundle (Test-Path $ProvisionBundle) -HasAdmin (Test-HasBootstrapAdmin) `
        -Seeded $script:provisionBundleSeeded -HasDomainKey (Test-Path $DomainKeyFile) `
        -ReseedRunning ([bool]$script:saveBundleTimer)
    if ($action -eq 'Save') { Save-ProvisionBundleCopy; return }
    if ($action -eq 'SaveUnchecked') {
        Save-ProvisionBundleCopy -Warning "The domain key is not on this PC, so the bundle could not be renewed. If it was made before an administrator was registered, PCs joined with it will not trust any administrator."
        return
    }
    if ($action -ne 'Reseal') { Set-BundleStatus (Get-BundleExportText $action) '#D13438'; return }

    $el.BtnDoneSaveBundle.IsEnabled   = $false
    $el.BtnHealthSaveBundle.IsEnabled = $false
    Set-BundleStatus "Renewing the bundle. Touch the domain security key (or type the domain passphrase) in the new window, then close it..." '#000000'

    # The reseed itself (payload, subprocess, exit handling, seeded flag) is
    # shared with the automatic post-admin-setup reseed — see
    # Invoke-ProvisionBundleReseed. A bundle that could not be renewed is not
    # saved: it may lack the administrator.
    Invoke-ProvisionBundleReseed -OnDone {
        param($code, $reason)
        $el.BtnDoneSaveBundle.IsEnabled   = $true
        $el.BtnHealthSaveBundle.IsEnabled = $true
        if ($code -eq 0) {
            Save-ProvisionBundleCopy
        } else {
            Set-BundleStatus (Get-ChildFailureText -What 'The bundle was not renewed and not saved.' -ExitCode $code -Reason $reason -Advice "Click 'Save provision bundle...' to try again.") '#D13438'
        }
    }
}

# ── Branch B: Join domain ─────────────────────────────────────────
$script:joinBundlePath = $null
$script:joinProcess    = $null
$script:joinTimer      = $null
$script:joinResult     = ''
$script:deviceEnrollProcess = $null
$script:deviceEnrollTimer   = $null
$script:deviceEnrollLogPath = $null
$script:deviceEnrollLogPos  = 0
$script:joinDeviceUrn  = $null

function Set-JoinBundle {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) {
        $el.TbJoinSelectedPath.Text = "File not found: $Path"
        $el.BtnNext.IsEnabled = $false
        return
    }
    if ([IO.Path]::GetExtension($Path).ToLowerInvariant() -ne '.dds') {
        $el.TbJoinSelectedPath.Text = "Not a *.dds file: $Path"
        $el.BtnNext.IsEnabled = $false
        return
    }
    $script:joinBundlePath = (Resolve-Path -LiteralPath $Path).Path
    $el.TbJoinSelectedPath.Text = $script:joinBundlePath
    $el.TbDropHint.Text = "Bundle selected: $([IO.Path]::GetFileName($script:joinBundlePath))"
    $el.BtnNext.IsEnabled = $true
}

function Get-CurrentJoinAction {
    return Get-JoinAction -HasAdmission (Test-Path $AdmissionCert) -HasDomainToml (Test-Path $DomainTomlFile) `
        -HasJoinEnv (Test-Path (Join-Path $DataRoot 'join.env')) `
        -IsFounder ((Test-Path (Join-Path $DataRoot 'bootstrap.env')) -or (Test-Path $DomainKeyFile) -or
                    (Test-Path (Join-Path $DataRoot 'bootstrap\.in-progress.json')))
}

function Enter-JoinDomain {
    # Where joining starts depends on how far this PC already is.
    switch (Get-CurrentJoinAction) {
        'Blocked'          { Set-Error -Message (Get-JoinBlockedText (Get-TomlString -Path $DomainTomlFile -Key 'name')) }
        'DeviceEnrollOnly' { Resume-DeviceEnroll }
        default            { Show-Page -Name 'PageJoinDomain_Bundle' }
    }
}

function Resume-DeviceEnroll {
    # The bundle was accepted earlier, only the registration is missing.
    Show-Page -Name 'PageJoinDomain_DeviceEnroll'
    Run-DeviceEnroll
}

function Run-JoinUnseal {
    if (-not $script:joinBundlePath -or -not (Test-Path -LiteralPath $script:joinBundlePath)) {
        Set-Error -Message "No bundle selected." -Retry { Return-ToPage 'PageJoinDomain_Bundle' }
        return
    }
    # "Already provisioned" means the node has a domain identity, not
    # merely the MSI-shipped stub node.toml. The MSI ships an
    # unprovisioned template node.toml (DdsBundle.wxs:166-169) and
    # NeverOverwrite preserves it across reinstalls, so checking node.toml
    # would block Join on every fresh install. Match the signal
    # Get-DdsOnboardingState.ps1 uses — domain.toml AND admission.cbor —
    # which is what 'dds-node provision' actually writes.
    if ((Get-CurrentJoinAction) -ne 'Provision') { Enter-JoinDomain; return }

    $bf = Get-Item -LiteralPath $script:joinBundlePath
    $el.TbJoinBundleSummary.Text = "File:  $($bf.FullName)`nSize:  $('{0:N0}' -f $bf.Length) bytes`nWritten: $($bf.LastWriteTime)"

    Show-Page -Name 'PageJoinDomain_Confirm'
    $el.TbJoinLog.Clear()
    Append-Log $el.TbJoinLog "[Console] Starting: dds-node provision $script:joinBundlePath"

    # The window closes by itself on success and stays open on failure. It
    # asks for the fingerprint itself (no --yes): this page cannot show the
    # fingerprint, so nobody has compared it yet.
    $script:joinResult  = New-ChildResultPath
    $script:joinProcess = Start-PayloadWindow -Template @'
. '__LOGIC__'
$global:LASTEXITCODE = 1
& '__NODEBIN__' provision --no-start '__BUNDLE__'
$code = $LASTEXITCODE
try { Save-ChildResult -Path '__RESULT__' -ExitCode $code } catch { Write-Host $_ }
if ($code -ne 0) {
    Write-Host ''
    Write-Host '=== This PC has NOT joined. The reason is above. ===' -ForegroundColor Red
    Read-Host 'Press Enter to close'
}
exit $code
'@ -Values @{
        LOGIC   = $SetupLogicScript
        NODEBIN = $NodeBin
        BUNDLE  = $script:joinBundlePath
        RESULT  = $script:joinResult
    }

    Append-Log $el.TbJoinLog "[Console] Provision PID $($script:joinProcess.Id)"

    $script:joinTimer = New-Object System.Windows.Threading.DispatcherTimer
    $script:joinTimer.Interval = [TimeSpan]::FromMilliseconds(700)
    $script:joinTimer.Add_Tick({
        # Guard on the timer still existing: a second tick can be queued on a
        # busy UI thread before the first nulls the timer; without this the
        # re-entrant tick calls .Stop() on $null and the exception bubbles up
        # through ShowDialog() as a spurious post-success crash.
        if ($script:joinTimer -and $script:joinProcess.HasExited) {
            $script:joinTimer.Stop(); $script:joinTimer = $null
            Complete-Join -Child (Get-ChildOutcome -Process $script:joinProcess -Path $script:joinResult)
        }
    })
    $script:joinTimer.Start()
}

function Complete-Join {
    param($Child)
    if ($Child.Code -eq 0 -and (Test-Path $AdmissionCert) -and (Test-Path $DomainTomlFile)) {
        Append-Log $el.TbJoinLog "[Console] The bundle was accepted; registering this PC..."
        Resume-DeviceEnroll
        return
    }
    $why = Get-ChildFailureText -What 'This PC has not joined the domain.' -ExitCode $Child.Code -Reason $Child.Error
    Set-Error -Message $why -Detail $el.TbJoinLog.Text -Retry { Run-JoinUnseal }
}

function Run-DeviceEnroll {
    if (-not (Test-Path $EnrollDeviceScript)) {
        Set-Error -Message "Enroll-DdsDevice.ps1 not found at $EnrollDeviceScript. Reinstall the MSI."
        return
    }
    $el.TbDeviceEnrollLog.Clear()
    $el.TbDeviceEnrollStatus.Text = "Working..."

    $script:deviceEnrollLogPath = Join-Path $env:TEMP ("dds-deviceenroll-{0:yyyyMMdd-HHmmss-fff}.log" -f (Get-Date))
    $script:deviceEnrollLogPos  = 0

    # No FIDO2 prompts in this stage so a hidden window is OK.
    $script:deviceEnrollProcess = Start-HiddenScript -Script $EnrollDeviceScript -LogPath $script:deviceEnrollLogPath

    Append-Log $el.TbDeviceEnrollLog "[Console] device-enroll PID $($script:deviceEnrollProcess.Id), tailing $script:deviceEnrollLogPath"

    $script:deviceEnrollTimer = New-Object System.Windows.Threading.DispatcherTimer
    $script:deviceEnrollTimer.Interval = [TimeSpan]::FromMilliseconds(700)
    $script:deviceEnrollTimer.Add_Tick({ Tick-DeviceEnroll })
    $script:deviceEnrollTimer.Start()
}

function Read-DeviceEnrollLog {
    # Tee-Object of Windows PowerShell 5.1 writes UTF-16.
    param([switch]$Final)
    $new = Read-NewLogLines -Path $script:deviceEnrollLogPath -Position $script:deviceEnrollLogPos `
        -Encoding ([Text.Encoding]::Unicode) -Final:$Final
    $script:deviceEnrollLogPos = $new.Position
    foreach ($line in $new.Lines) {
        Append-Log $el.TbDeviceEnrollLog $line
        if ($line -match '^##DDS-DEVICE-ENROLL## phase=node-started') {
            $el.TbDeviceEnrollStatus.Text = "Node service started."
        }
        elseif ($line -match '^##DDS-DEVICE-ENROLL## phase=device-enrolled urn=(.+)$') {
            $script:joinDeviceUrn = $Matches[1].Trim()
            $el.TbDeviceEnrollStatus.Text = "$env:COMPUTERNAME is registered with the domain."
        }
        elseif ($line -match '^##DDS-DEVICE-ENROLL## phase=appsettings-stamped') {
            $el.TbDeviceEnrollStatus.Text = "Configuration saved."
        }
        elseif ($line -match '^##DDS-DEVICE-ENROLL## phase=services-started') {
            $el.TbDeviceEnrollStatus.Text = "Services running."
        }
    }
}

function Tick-DeviceEnroll {
    # Guard on the timer still existing so a re-entrant tick queued before the
    # first nulls it can't call .Stop() on $null (the post-success crash).
    if (-not $script:deviceEnrollTimer) { return }
    Read-DeviceEnrollLog
    if (-not $script:deviceEnrollProcess -or -not $script:deviceEnrollProcess.HasExited) { return }
    $script:deviceEnrollTimer.Stop(); $script:deviceEnrollTimer = $null
    Read-DeviceEnrollLog -Final
    $code = $script:deviceEnrollProcess.ExitCode
    if ($code -eq 0) {
        $el.TbJoinDoneDeviceUrn.Text = "This PC: $env:COMPUTERNAME"
        if ($script:joinDeviceUrn) { $el.TbJoinDoneDeviceUrn.Text += "`nDevice URN: $script:joinDeviceUrn" }
        Show-Page -Name 'PageJoinDomain_Done'
        Update-ConnectionHint -Now
    } else {
        $why = Get-LastErrorLine $el.TbDeviceEnrollLog.Text
        if (-not $why) { $why = "The setup script stopped with code $code." }
        Set-Error -Message "This PC has joined the domain, but setting it up did not finish. $why" `
            -Detail $el.TbDeviceEnrollLog.Text -Retry { Resume-DeviceEnroll }
    }
}

# ── Branch C: Enroll FIDO key for current user ────────────────────
$script:enrollProcess     = $null
$script:enrollTimer       = $null
$script:enrollRead        = $null   # pending ReadLineAsync on the helper's stdout
$script:enrollReason      = ''
$script:enrollUrn         = $null
$script:enrollPollTimer   = $null

function Set-EnrollExplainerText {
    if ($ElevatedAsOther) {
        $el.TbEnrollExplain.Text = $OtherUserText
        $el.TbEnrollExplain.Foreground = [Windows.Media.Brushes]::DarkRed
        return
    }
    $u = $identity.Name
    $el.TbEnrollExplain.Text = "This registers a security key for the Windows account you are signed in as right now -- $u -- and the new DDS user will be named after it. IMPORTANT: only the owner of '$u' should register their key here. Setting up a different person? Do not do it here: their key would unlock '$u'. Use 'Users & Policy' > 'Create a Windows account for a person' instead."
}

function Validate-WindowsPassword {
    param([string]$Password)
    # Best-effort local validation. Calling LogonUser from PowerShell needs
    # P/Invoke; we use the Windows API via Add-Type.
    if (-not ('Win32Logon' -as [type])) {
        Add-Type -Namespace Win32 -Name Logon -MemberDefinition @"
[System.Runtime.InteropServices.DllImport("advapi32.dll", SetLastError = true)]
public static extern bool LogonUser(string lpszUsername, string lpszDomain, string lpszPassword, int dwLogonType, int dwLogonProvider, out System.IntPtr phToken);
[System.Runtime.InteropServices.DllImport("kernel32.dll")]
public static extern bool CloseHandle(System.IntPtr hObject);
"@
    }
    $username = $env:USERNAME
    $domain   = if ($env:USERDOMAIN) { $env:USERDOMAIN } else { '.' }
    $token = [IntPtr]::Zero
    # LOGON32_LOGON_NETWORK = 3, LOGON32_PROVIDER_DEFAULT = 0
    $ok = [Win32.Logon]::LogonUser($username, $domain, $Password, 3, 0, [ref]$token)
    if ($ok) { [Win32.Logon]::CloseHandle($token) | Out-Null }
    return [bool]$ok
}

function Run-EnrollUser {
    if (-not (Test-Path $EnrollUserBin)) {
        Set-Error -Message "dds-enroll-user.exe not found at $EnrollUserBin. Reinstall the MSI."
        return
    }
    $pw = $el.PwBox.Password
    if ([string]::IsNullOrEmpty($pw)) {
        $el.TbPwStatus.Text = "Password is required."
        return
    }
    $el.TbPwStatus.Text = "Verifying..."
    if (-not (Validate-WindowsPassword -Password $pw)) {
        $el.TbPwStatus.Text = "Password rejected by Windows. Try again."
        return
    }
    $el.TbPwStatus.Text = ""

    # Show the touch page; the OS WebAuthn dialog will pop on top.
    Show-Page -Name 'PageEnrollUser_Touch'
    $el.TbEnrollLog.Clear()
    $el.TbTouchStatus.Text = "Starting enrollment..."

    $script:enrollUrn    = $null
    $script:enrollReason = ''
    try {
        $script:enrollProcess = Start-ProcessWithSecret -FilePath $EnrollUserBin -Arguments '--password-stdin' -Secret $pw
        $script:enrollRead    = $script:enrollProcess.StandardOutput.ReadLineAsync()
    } catch {
        Set-Error -Message "The key registration could not be started: $($_.Exception.Message)" -Retry { Return-ToPage 'PageEnrollUser_Password' }
        return
    } finally {
        # Wipe the in-process password.
        $el.PwBox.Clear()
        $pw = $null
    }

    Append-Log $el.TbEnrollLog "[Console] dds-enroll-user PID $($script:enrollProcess.Id)"

    $script:enrollTimer = New-Object System.Windows.Threading.DispatcherTimer
    $script:enrollTimer.Interval = [TimeSpan]::FromMilliseconds(500)
    $script:enrollTimer.Add_Tick({ Tick-EnrollUser })
    $script:enrollTimer.Start()
}

function Read-EnrollOutput {
    # Shows the helper's status lines that have arrived. With -Final the
    # helper is gone, so wait shortly for the rest of what it wrote.
    param([switch]$Final)
    try {
        while ($script:enrollRead -and ($script:enrollRead.IsCompleted -or ($Final -and $script:enrollRead.Wait(2000)))) {
            $line = $script:enrollRead.Result
            if ($null -eq $line) { $script:enrollRead = $null; return }
            Show-EnrollLine $line
            $script:enrollRead = $script:enrollProcess.StandardOutput.ReadLineAsync()
        }
    } catch {
        $script:enrollRead = $null
        Append-Log $el.TbEnrollLog "[Console] Lost the status output: $($_.Exception.Message)"
    }
}

function Show-EnrollLine {
    param([string]$Line)
    Append-Log $el.TbEnrollLog $Line
    $obj = ConvertFrom-DdsJson $Line
    switch (Get-DdsProp $obj 'phase' '') {
        'start'         { $el.TbTouchStatus.Text = "Starting..." }
        'touch1_prompt' { $el.TbTouchStatus.Text = "Touch your security key now (1 of 2)." }
        'key_made'      { $el.TbTouchStatus.Text = "Key registered. Get ready for the second touch..." }
        'touch2_prompt' { $el.TbTouchStatus.Text = "Touch your security key again (2 of 2)." }
        'hmac_done'     { $el.TbTouchStatus.Text = "Deriving unlock secret..." }
        'vault_written' { $el.TbTouchStatus.Text = "Encrypted password saved locally." }
        'enroll_posted' {
            $script:enrollUrn = [string](Get-DdsProp $obj 'urn' '')
            $el.TbTouchStatus.Text = "Sent to DDS."
        }
        'cancelled'     { $el.TbTouchStatus.Text = "Cancelled." }
        # 'local only': DDS refused the key, and its entry could not be taken
        # back from this PC. It signs nobody in, so it is a failure as well.
        { $_ -in 'enroll_failed_local_only', 'error' } {
            $script:enrollReason = ConvertTo-FriendlyDdsError (Get-DdsProp $obj 'message' '')
            $el.TbTouchStatus.Text = $script:enrollReason
        }
    }
}

function Tick-EnrollUser {
    # Guard on the timer still existing so a re-entrant tick queued before the
    # first nulls it can't call .Stop() on $null (the post-success crash).
    if (-not $script:enrollTimer) { return }
    Read-EnrollOutput
    if (-not $script:enrollProcess -or -not $script:enrollProcess.HasExited) { return }
    $script:enrollTimer.Stop(); $script:enrollTimer = $null
    Read-EnrollOutput -Final
    Complete-EnrollUser -ExitCode $script:enrollProcess.ExitCode
}

function Complete-EnrollUser {
    param($ExitCode)
    # The password box is empty again, so "Try again" starts there.
    $retry = { Return-ToPage 'PageEnrollUser_Password' }
    $why = if ($script:enrollReason) { $script:enrollReason } else { "The helper stopped with code $ExitCode." }
    switch (Get-EnrollOutcome $ExitCode) {
        'Posted' {
            $el.TbEnrollUrn.Text = if ($script:enrollUrn) { "Your URN: $script:enrollUrn" } else { "" }
            Show-Page -Name 'PageEnrollUser_AwaitingApproval'
            Start-EnrollPolling
        }
        'Cancelled' {
            Set-Error -Message "Cancelled. Your key was not registered." -Detail $el.TbEnrollLog.Text -Retry $retry
        }
        default {
            Set-Error -Message "Your key was not registered. $why" -Detail $el.TbEnrollLog.Text -Retry $retry
        }
    }
}

function Start-EnrollPolling {
    if ($script:enrollPollTimer) { $script:enrollPollTimer.Stop() }
    $script:enrollPollTimer = New-Object System.Windows.Threading.DispatcherTimer
    $script:enrollPollTimer.Interval = [TimeSpan]::FromSeconds(5)
    $script:enrollPollTimer.Add_Tick({ Tick-EnrollPoll })
    $script:enrollPollTimer.Start()
    Tick-EnrollPoll  # immediate first probe
}

function Tick-EnrollPoll {
    # Best-effort: the enrollment stands whether or not this check works.
    $json = ''
    $color = '#555555'
    try { $json = Invoke-DdsNodeGet -Path '/v1/enrolled-users?device_urn=' } catch { $json = '' }
    $now = '{0:HH:mm:ss}' -f (Get-Date)
    $approval = Get-EnrollmentApproval -Json $json -Urn $script:enrollUrn
    switch ($approval.State) {
        'Approved' {
            $text  = 'Approved by an administrator. Passwordless sign-in is active.'
            $color = '#107C10'
            $script:enrollPollTimer.Stop()
        }
        'Waiting'  { $text = "Waiting for approval. Last checked $now." }
        default    { $text = "Waiting for approval. Could not check at $now; trying again. Make sure the DdsNode service is running." }
    }
    $el.TbEnrollPollStatus.Text = $text
    $el.TbEnrollPollStatus.Foreground = ConvertTo-Brush $color
}

function Invoke-DdsNodeGet {
    param([string]$Path)
    $client = New-Object System.IO.Pipes.NamedPipeClientStream('.', 'dds-api', [System.IO.Pipes.PipeDirection]::InOut)
    try {
        $client.Connect(2000)
        $req = "GET $Path HTTP/1.1`r`nHost: localhost`r`nUser-Agent: DdsConsole-Poll/1.0`r`nConnection: close`r`n`r`n"
        $reqBytes = [Text.Encoding]::UTF8.GetBytes($req)
        $client.Write($reqBytes, 0, $reqBytes.Length); $client.Flush()
        $ms = New-Object System.IO.MemoryStream
        $buf = New-Object byte[] 8192
        while (($n = $client.Read($buf, 0, $buf.Length)) -gt 0) { $ms.Write($buf, 0, $n) }
        $raw = [Text.Encoding]::UTF8.GetString($ms.ToArray())
        $sep = $raw.IndexOf("`r`n`r`n")
        return $raw.Substring($sep + 4)
    } finally {
        $client.Dispose()
    }
}

# ── Health page (re-used) ─────────────────────────────────────────
$script:nodeStatus   = Get-NodeStatusModel ''
$script:nodeStatusAt = [DateTime]::MinValue
$script:appliedJson  = $null

function Update-NodeStatus {
    # What dds-node says about this PC and what the policy agent has done.
    # Looked up every 10 seconds at most: this runs on the window's thread.
    param([switch]$Now)
    if (-not $Now -and ((Get-Date) - $script:nodeStatusAt).TotalSeconds -lt 10) { return }
    $script:nodeStatusAt = Get-Date
    $json = ''
    if (Test-Path '\\.\pipe\dds-api') {
        try { $json = Invoke-DdsNodeGet -Path '/v1/status' } catch { Write-Host "No status: $($_.Exception.Message)" }
    }
    $script:nodeStatus = Get-NodeStatusModel $json
    $el.TbNodeStatus.Text   = $script:nodeStatus.Text
    $el.TbNodeWarnings.Text = $script:nodeStatus.Warnings

    $applied = (Read-NewLogLines -Path $AppliedStateFile -Final).Lines -join "`n"
    if (-not $applied -and (Test-Path -LiteralPath $AppliedStateFile)) { $applied = 'unreadable' }
    if ($applied -ne $script:appliedJson) {
        $script:appliedJson = $applied
        $model = Get-AppliedStateModel $applied
        $el.TbApplied.Text        = $model.Text
        $el.DgApplied.ItemsSource = $model.Rows
    }
}

function Update-ConnectionHint {
    # The last page of a new domain and of a join. A text that did not change is
    # left alone, so that a command in it can be selected and copied.
    param([switch]$Now)
    Update-NodeStatus -Now:$Now
    $connected = $script:nodeStatus.Connected
    $first = if ($connected -gt 0) { '' } else { "Before you add another machine: $(Get-FirewallText $InstallRoot)" }
    $join  = Get-JoinConnectionText -Connected $connected -Steps (Get-ConnectionSteps $InstallRoot)
    if ($el.TbDoneConnect.Text -ne $first)    { $el.TbDoneConnect.Text = $first }
    if ($el.TbJoinDoneConnect.Text -ne $join) { $el.TbJoinDoneConnect.Text = $join }
}

function Refresh-Health {
    param([switch]$Now)
    $rows = New-Object System.Collections.ObjectModel.ObservableCollection[Object]
    foreach ($svc in @('DdsNode','DdsAuthBridge','DdsPolicyAgent')) {
        $s = Get-Service -Name $svc -ErrorAction SilentlyContinue
        $bin = ''
        if ($s) {
            try { $bin = (Get-CimInstance Win32_Service -Filter "Name='$svc'").PathName } catch { $bin = '' }
        }
        $rows.Add([pscustomobject]@{
            Name      = $svc
            Status    = if ($s) { $s.Status } else { 'not registered' }
            StartType = if ($s) { $s.StartType } else { '-' }
            BinPath   = $bin
        })
    }
    $el.DgServices.ItemsSource = $rows

    $pipe = Test-Path '\\.\pipe\dds-api'
    if ($pipe) {
        $el.TbPipe.Text = "DdsNode pipe: OPEN"
        $el.TbPipe.Foreground = ConvertTo-Brush '#008000'
    } else {
        $reason = Get-NodeStopReason -LogPath $NodeLog
        $el.TbPipe.Text = if (-not (Test-NodeTomlHasDomain -Path $NodeConfigFile)) { 'DdsNode is not running, because this PC does not belong to a domain yet.' }
                          elseif ($reason) { "DdsNode has stopped. $reason (Log: $NodeLog)" }
                          else             { 'DdsNode pipe: closed' }
        $el.TbPipe.Foreground = ConvertTo-Brush '#B33A00'
    }
    Update-NodeStatus -Now:($Now -or -not $pipe)

    $found = @()
    foreach ($p in @(
        @{ P=(Join-Path $NodeData 'domain.toml');    L='domain.toml' }
        @{ P=(Join-Path $NodeData 'domain_key.bin'); L='domain_key.bin' }
        @{ P=(Join-Path $NodeData 'admission.cbor'); L='admission.cbor' }
        @{ P=$NodeConfigFile;                         L='config\node.toml' }
        @{ P=$ProvisionBundle;                        L='provision.dds' }
    )) { if (Test-Path $p.P) { $found += $p.L } }
    $el.TbStateInv.Text = if ($found.Count -gt 0) { "State: " + ($found -join ', ') } else { "State: (none)" }

    if (Test-Path $AuthBridgeLog) {
        try {
            $tail = Get-Content $AuthBridgeLog -Tail 30 -ErrorAction Stop
            $el.TbLogTail.Text = $tail -join "`r`n"; $el.TbLogTail.ScrollToEnd()
        } catch {
            $el.TbLogTail.Text = "(unable to read ${AuthBridgeLog}: $($_.Exception.Message))"
        }
    } else {
        $el.TbLogTail.Text = "(authbridge.log not present yet)"
    }
}

$healthTimer = New-Object System.Windows.Threading.DispatcherTimer
$healthTimer.Interval = [TimeSpan]::FromSeconds(2)
$healthTimer.Add_Tick({
    switch ($script:currentPage) {
        'PageHealth'          { Refresh-Health }
        'PageNewDomain_Done'  { Update-ConnectionHint }
        'PageJoinDomain_Done' { Update-ConnectionHint }
    }
})

# ── Welcome tile clicks ───────────────────────────────────────────
function Wire-Tile { param($Tile, [string]$TargetPage)
    $Tile.add_MouseLeftButtonUp({ Show-Page -Name $TargetPage }.GetNewClosure())
}

$el.TileNewDomain.add_MouseLeftButtonUp({ Show-Page -Name 'PageNewDomain_Identity' })
$el.TileJoinDomain.add_MouseLeftButtonUp({ Enter-JoinDomain })
$el.TileEnrollUser.add_MouseLeftButtonUp({
    Set-EnrollExplainerText
    Show-Page -Name 'PageEnrollUser_Explainer'
})
$el.TileUsersPolicy.add_MouseLeftButtonUp({ Show-Page -Name 'PagePolicy' })
$el.TileHealth.add_MouseLeftButtonUp({
    Refresh-Health -Now
    Show-Page -Name 'PageHealth'
})

# Annotate Welcome page based on probe.
function Update-WelcomeText {
    $msg = "Pick the option that matches your role on this machine."
    switch ($script:state.Branch) {
        'NewDomain'  { $msg = "No domain detected. We recommend starting a new DDS domain on this machine." }
        'JoinDomain' { $msg = "A bundle was supplied. Click 'Join an existing DDS domain' below to use it." }
        'EnrollUser' { $msg = "This machine is already part of a domain. We recommend setting up passwordless sign-in for your account." }
        'Health'     { $msg = "Everything looks set up. You can view service status or open the tray agent." }
    }
    if ((Get-CurrentJoinAction) -eq 'DeviceEnrollOnly') {
        $msg = "This machine has joined a domain, but its setup is not finished. Click 'Join an existing DDS domain' to finish it."
    }
    $el.WelcomeDetected.Text = $msg
}
Update-WelcomeText

function Update-OnboardingState {
    # The probe at start is out of date once a domain was joined or left.
    $script:state = Get-OnboardingState
    Update-WelcomeText
}

# ── Resume page wire-up ───────────────────────────────────────────
if ($state.ResumeMarker) {
    $rm = $state.ResumeMarker
    $el.ResumeDetail.Text = "Last step: $($rm.step)/9 ($($rm.slug)). Started: $($rm.timestamp). Domain: $($rm.domain_name) / $($rm.org_hash)."
}
$el.BtnResumeRestart.add_Click({
    if (-not (Test-Path $ResetScript)) {
        Set-Error -Message "Reset-DdsBootstrap.ps1 not found at $ResetScript. Reinstall the DDS MSI."
        return
    }
    $keyHere = Test-Path -LiteralPath (Join-Path $NodeData 'domain_key.bin')
    $why = Confirm-DomainKeyRemoval | Select-Object -Last 1
    if ($why -cne '') { $el.ResumeDetail.Text = $why; return }
    $code = Start-DdsPowerShell -Arguments (Get-ResetArguments -Script $ResetScript -InstallDir $InstallRoot -DataDir $DataRoot -DeleteDomainKey:$keyHere)
    if ($code -ne 0) {
        Set-Error -Message "The old setup was not fully removed (exit $code)." -Detail "Close programs that use files in $DataRoot, then run this in PowerShell as administrator to see what is left:`r`n& `"$ResetScript`""
        return
    }
    Show-Page -Name 'PageWelcome' -NoStack
})
$el.BtnResumeNew.add_Click({ Show-Page -Name 'PageWelcome' -NoStack })

# ── Drag-and-drop on the bundle page ──────────────────────────────
$el.DropTarget.add_DragOver({
    param($s,$e)
    if ($e.Data.GetDataPresent([Windows.DataFormats]::FileDrop)) {
        $e.Effects = [Windows.DragDropEffects]::Copy
    } else {
        $e.Effects = [Windows.DragDropEffects]::None
    }
    $e.Handled = $true
})
$el.DropTarget.add_Drop({
    param($s,$e)
    $files = $e.Data.GetData([Windows.DataFormats]::FileDrop)
    if ($files -and $files.Length -gt 0) {
        Set-JoinBundle -Path $files[0]
    }
})

$el.BtnJoinBrowse.add_Click({
    $dlg = New-Object Microsoft.Win32.OpenFileDialog
    $dlg.Title = "Pick a DDS provision bundle"
    $dlg.Filter = "DDS Provision Bundle (*.dds)|*.dds|All files (*.*)|*.*"
    $dlg.CheckFileExists = $true
    if ($dlg.ShowDialog($window)) { Set-JoinBundle -Path $dlg.FileName }
})

# Pre-fill bundle path from -BundlePath.
if ($BundlePath -and (Test-Path -LiteralPath $BundlePath)) {
    Set-JoinBundle -Path $BundlePath
}

# ── Done page wire-up ─────────────────────────────────────────────
$el.BtnDoneSaveBundle.add_Click({ Run-NewDomainSaveBundle })
$el.BtnDoneRetryAdmin.add_Click({ Run-AdminSetupStep })
$el.BtnErrorRetry.add_Click({ if ($script:errorRetry) { & $script:errorRetry } })

function Open-TrayAgent {
    $problem = ''
    if (-not (Test-Path $TrayAgent)) { $problem = 'DdsTrayAgent.exe is missing. Reinstall the DDS MSI.' }
    else {
        try { Start-Process $TrayAgent } catch { $problem = "The tray agent did not start: $($_.Exception.Message)" }
    }
    if ($problem) { [Windows.MessageBox]::Show($window, $problem, 'DDS Console', 'OK', 'Warning') | Out-Null }
}
$el.BtnDoneTray.add_Click({ Open-TrayAgent })
$el.BtnJoinDoneTray.add_Click({ Open-TrayAgent })

# ── Health page wire-up ───────────────────────────────────────────
function Set-DdsServices {
    # Starts or stops all three services. Returns one sentence per failure.
    param([ValidateSet('start','stop')][string]$Change)
    $names = @('DdsNode','DdsAuthBridge','DdsPolicyAgent')
    if ($Change -eq 'stop') { [Array]::Reverse($names) }
    foreach ($svc in $names) {
        try {
            if ($Change -eq 'start') { Start-Service -Name $svc -ErrorAction Stop }
            else                     { Stop-Service -Name $svc -Force -ErrorAction Stop }
        } catch {
            "$svc did not ${Change}: $($_.Exception.Message)"
        }
    }
}

function Set-DdsServicesFromUi {
    param([string]$Change)
    $problems = @(Set-DdsServices -Change $Change)
    Refresh-Health
    $el.TbHealthMsg.Foreground = ConvertTo-Brush '#D13438'
    $el.TbHealthMsg.Text = if ($problems.Count -eq 0) { '' } else {
        ($problems -join ' ') + " Why: see $NodeLog for DdsNode, the 'authbridge.log' tab below for DdsAuthBridge, and Event Viewer > Windows Logs > Application for DdsPolicyAgent."
    }
}

$el.BtnRefresh.add_Click({ Refresh-Health -Now })
$el.BtnTray.add_Click({ Open-TrayAgent })
$el.BtnStartAll.add_Click({ Set-DdsServicesFromUi 'start' })
$el.BtnStopAll.add_Click({ Set-DdsServicesFromUi 'stop' })
$el.BtnHealthSaveBundle.add_Click({ Run-NewDomainSaveBundle })
$el.BtnVerifyReplication.add_Click({
    if (-not (Test-Path $VerifyScript)) {
        Set-BundleStatus "Verify-DdsReplication.ps1 is missing. Reinstall the DDS MSI." '#D13438'
        return
    }
    Start-PayloadWindow -Template @'
& '__SCRIPT__' -InstallRoot '__INSTALL__' -DataRoot '__DATA__'
Write-Host ''
Read-Host 'Press Enter to close'
'@ -Values @{ SCRIPT = $VerifyScript; INSTALL = $InstallRoot; DATA = $DataRoot } | Out-Null
})

# ── Users & Policy page ───────────────────────────────────────────
$script:pubGrantCmd       = ''
$script:pubNodeUrn        = ''
$script:policyUsersLoaded = $false
$script:pubInitDone       = $false

function Get-ComboText {
    param($Cb)
    if ($Cb -and $Cb.SelectedItem) { return [string]$Cb.SelectedItem.Content }
    return ''
}

# Run the `dds` CLI, capturing stdout/stderr and the exit code without
# tripping $ErrorActionPreference='Stop' (native stderr via `2>&1` would).
function Invoke-DdsCli {
    param([string[]]$DdsArgs)
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName  = $DdsBin
    $psi.Arguments = Join-ProcessArguments $DdsArgs
    $psi.UseShellExecute        = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError  = $true
    $psi.StandardOutputEncoding = [Text.Encoding]::UTF8
    $psi.StandardErrorEncoding  = [Text.Encoding]::UTF8
    $psi.CreateNoWindow         = $true
    $p = [System.Diagnostics.Process]::Start($psi)
    # Drain stdout asynchronously while reading stderr, so a child that fills
    # one pipe buffer can't deadlock against the parent reading the other.
    $outTask = $p.StandardOutput.ReadToEndAsync()
    $err = $p.StandardError.ReadToEnd()
    $p.WaitForExit()
    $out = $outTask.GetAwaiter().GetResult()
    return [pscustomobject]@{ ExitCode = $p.ExitCode; Out = $out; Err = $err }
}

function Refresh-PublisherStatus {
    $amber  = ConvertTo-Brush '#FFF4CE'
    $amberB = ConvertTo-Brush '#E0C36B'
    $green  = ConvertTo-Brush '#DFF6DD'
    $greenB = ConvertTo-Brush '#6BB700'
    try {
        $body = Invoke-DdsNodeGet -Path '/v1/policy/publisher-status?platform=windows'
        $st = $body | ConvertFrom-Json
        # Invoke-DdsNodeGet returns the body without inspecting the HTTP
        # status. An admin-gate 403 yields a valid JSON error body
        # ({"error":"not_authorized"}) with no can_publish field — detect it
        # by shape so we don't mislabel a permission problem as "no capability".
        $props = @($st.PSObject.Properties.Name)
        if ($props -notcontains 'can_publish') {
            $el.PubBanner.Background  = $amber
            $el.PubBanner.BorderBrush = $amberB
            $el.TbPubStatus.Text = "Could not check whether this machine may publish policy. $(ConvertTo-FriendlyDdsError $body)"
            $el.BtnPubCopyGrant.Visibility = 'Collapsed'
            $el.BtnPubAuthorize.Visibility = 'Collapsed'
            return
        }
        if ($st.can_publish) {
            $el.PubBanner.Background  = $green
            $el.PubBanner.BorderBrush = $greenB
            $el.TbPubStatus.Text = "This node is authorized to publish policy. New accounts and policies replicate to peers within ~60 seconds."
            $el.BtnPubCopyGrant.Visibility = 'Collapsed'
            $el.BtnPubAuthorize.Visibility = 'Collapsed'
            $script:pubGrantCmd = ''
        } else {
            $el.PubBanner.Background  = $amber
            $el.PubBanner.BorderBrush = $amberB
            $script:pubNodeUrn  = [string]$st.node_urn
            $script:pubGrantCmd = [string]$st.grant_command
            # One-time: publish this node's identity so a future admin
            # approval can bind to it (admin_vouch needs a live attestation).
            if (-not $script:pubInitDone) {
                $problem = ''
                try {
                    $init = Invoke-DdsCli @('--node-url', $NodeUrl, 'policy', 'publisher-init')
                    if ($init.ExitCode -ne 0) { $problem = "$($init.Err)$($init.Out)".Trim() }
                } catch { $problem = $_.Exception.Message }
                $script:pubInitDone = -not $problem
                if ($problem) { Append-Log $el.TbPolicyLog "[authorize] This machine is not known to the domain yet, so it cannot be authorized. $problem Click 'Re-check' to try again." }
            }
            $el.TbPubStatus.Text = "This machine is not yet authorized to publish policy to the domain. If the DDS admin key is on THIS PC, click 'Authorize this machine' and touch it (one-time). Otherwise, copy this machine's ID and have an admin authorize it from their PC."
            $el.BtnPubCopyGrant.Visibility = 'Visible'
            $el.BtnPubAuthorize.Visibility = 'Visible'
        }
    } catch {
        $el.PubBanner.Background  = $amber
        $el.PubBanner.BorderBrush = $amberB
        $el.TbPubStatus.Text = "Could not check whether this machine may publish policy. Is the DdsNode service running?  ($($_.Exception.Message))"
        $el.BtnPubCopyGrant.Visibility = 'Collapsed'
        $el.BtnPubAuthorize.Visibility = 'Collapsed'
    }
}

$script:userNames   = @{}   # subject URN -> display name, for messages
$script:deviceNames = @{}   # device URN  -> host name

function Load-EnrolledUsers {
    try {
        $list = ConvertFrom-DdsList -Json (Invoke-DdsNodeGet -Path '/v1/enrolled-users?device_urn=') -Name 'users' -IdField 'subject_urn'
    } catch {
        $list = [pscustomobject]@{ Items = @(); Problem = "Is the DdsNode service running? ($($_.Exception.Message))" }
    }
    if ($list.Problem) {
        Append-Log $el.TbPolicyLog "[users] The list of people could not be loaded. $($list.Problem)"
        return $false
    }
    $el.CbClaimSubject.Items.Clear()
    foreach ($u in $list.Items) {
        $suffix = if ($u.vouched) { '' } else { '  (not yet approved)' }
        $item = New-Object Windows.Controls.ComboBoxItem
        $item.Content = "$($u.display_name)  -  $($u.subject_urn)$suffix"
        $item.Tag     = [pscustomobject]@{ Urn = [string]$u.subject_urn; Vouched = [bool]$u.vouched; Display = [string]$u.display_name }
        [void]$el.CbClaimSubject.Items.Add($item)
        $script:userNames[[string]$u.subject_urn] = [string]$u.display_name
    }
    Append-Log $el.TbPolicyLog "[users] loaded $($list.Items.Count) enrolled user(s)"
    if ($list.LeftOut) { Append-Log $el.TbPolicyLog "[users] $($list.LeftOut)" }
    return $true
}

function Load-Devices {
    # Fills "Only a specific computer" and keeps the choice made before.
    try {
        $json = Invoke-DdsNodeGet -Path '/v1/devices'
        $list = ConvertFrom-DdsList -Json $json -Name 'devices' -IdField 'device_urn'
    } catch {
        $list = [pscustomobject]@{ Items = @(); Problem = "Is the DdsNode service running? ($($_.Exception.Message))" }
    }
    if ($list.Problem) {
        Append-Log $el.TbPolicyLog "[computers] The list of computers could not be loaded. $($list.Problem)"
        return
    }
    if ($list.LeftOut) { Append-Log $el.TbPolicyLog "[computers] $($list.LeftOut)" }
    foreach ($d in $list.Items) {
        $script:deviceNames[[string](Get-DdsProp $d 'device_urn' '')] = [string](Get-DdsProp $d 'hostname' '(no name)')
    }
    $before = if ($el.CbAcctDevice.SelectedItem) { [string]$el.CbAcctDevice.SelectedItem.Tag } else { '' }
    $el.CbAcctDevice.Items.Clear()
    foreach ($choice in @(ConvertTo-DeviceChoices $json)) {
        $item = New-Object Windows.Controls.ComboBoxItem
        $item.Content = $choice.Label
        $item.Tag     = $choice.Urn
        [void]$el.CbAcctDevice.Items.Add($item)
        if ($choice.Urn -eq $before) { $el.CbAcctDevice.SelectedItem = $item }
    }
}

function Enter-PolicyPage {
    Refresh-PublisherStatus
    # Load the user list once, but only latch the flag on a successful load
    # so a failure (e.g. node still starting) retries on the next entry.
    if (-not $script:policyUsersLoaded) {
        if (Load-EnrolledUsers) { $script:policyUsersLoaded = $true }
    }
    Load-Devices
}

# The version of a policy that is in force, as JSON; free text when the node
# cannot be asked.
function Get-CurrentPolicyJson {
    param([string]$Platform, [string]$PolicyId)
    try {
        return (Invoke-DdsNodeGet -Path ("/v1/policy/current?platform={0}&policy_id={1}" -f $Platform, [Uri]::EscapeDataString($PolicyId)))
    } catch {
        return "The DDS service did not answer ($($_.Exception.Message)). Check that the DdsNode service is running, then try again."
    }
}

# Write the document to a temp file (UTF-8, no BOM — the CLI's JSON
# parser does not skip a BOM) and publish via the `dds` CLI. Returns $true
# when it was published; the output box says what happened.
function Publish-Policy {
    param([string]$Platform, [string]$Json, [switch]$AutoVersion)
    if (-not (Test-Path $DdsBin)) {
        Append-Log $el.TbPolicyLog "[publish] dds.exe not found at $DdsBin — reinstall the MSI."
        return $false
    }
    $sub = switch ($Platform) {
        'windows' { 'publish-windows' }
        'macos'   { 'publish-macos' }
        'linux'   { 'publish-linux' }
        default   { 'publish-windows' }
    }
    $tmp = Join-Path $env:TEMP ("dds-policy-{0:yyyyMMdd-HHmmss-fff}.json" -f (Get-Date))
    try {
        [System.IO.File]::WriteAllText($tmp, $Json, (New-Object System.Text.UTF8Encoding($false)))
        Append-Log $el.TbPolicyLog "[publish] $Platform policy..."
        $cliArgs = @('--node-url', $NodeUrl, 'policy', $sub, '--from-file', $tmp)
        if ($AutoVersion) { $cliArgs += '--auto-version' }
        $r = Invoke-DdsCli $cliArgs
        foreach ($line in ($r.Out -split "`r?`n")) { if ($line.Trim()) { Append-Log $el.TbPolicyLog $line } }
        foreach ($line in ($r.Err -split "`r?`n")) { if ($line.Trim()) { Append-Log $el.TbPolicyLog $line } }
        if ($r.ExitCode -eq 0) {
            Append-Log $el.TbPolicyLog "[publish] Done. Other nodes normally have it within about a minute."
            Refresh-PublisherStatus
            return $true
        }
        Append-Log $el.TbPolicyLog "[publish] NOT published. The reason is in the lines above."
        return $false
    } catch {
        Append-Log $el.TbPolicyLog "[publish] NOT published: $($_.Exception.Message)"
        return $false
    } finally {
        if (Test-Path $tmp) { Remove-Item -Force -ErrorAction SilentlyContinue $tmp }
    }
}

function Publish-PastedPolicy {
    param([string]$Platform, [string]$Json)
    if (-not $Json.Trim()) { Append-Log $el.TbPolicyLog "[publish] nothing to publish (JSON is empty)"; return }
    try { $doc = $Json | ConvertFrom-Json } catch { Append-Log $el.TbPolicyLog "[publish] invalid JSON: $($_.Exception.Message)"; return }
    $policyId = [string](Get-DdsProp $doc 'policy_id' '')
    if (-not $policyId) { Append-Log $el.TbPolicyLog "[publish] NOT published: the policy has no policy_id."; return }
    $question = Get-StaleVersionQuestion -Json $Json -CurrentJson (Get-CurrentPolicyJson -Platform $Platform -PolicyId $policyId)
    if ($question) {
        if ([Windows.MessageBox]::Show($window, $question, 'Publish policy', 'YesNo', 'Question') -ne 'Yes') {
            Append-Log $el.TbPolicyLog "[publish] Cancelled. Nothing was published."
            return
        }
    }
    [void](Publish-Policy -Platform $Platform -Json $Json -AutoVersion:([bool]$question))
}

function Publish-ClaimAccount {
    # Step 5. The inputs were validated by the caller. One policy per
    # username, so publishing for a second computer extends the first one.
    param([string]$User, [string]$Subject, [string]$FullName, [string[]]$Groups, [string]$DeviceUrn, [bool]$PwNeverExpires)
    $current = Get-CurrentPolicyJson -Platform 'windows' -PolicyId "windows/claim/$User"
    $plan = Resolve-ClaimPublish -Username $User -Subject $Subject -DeviceUrn $DeviceUrn -CurrentJson $current `
        -Groups $Groups -FullName $FullName -PwNeverExpires $PwNeverExpires
    if ($plan.Action -eq 'Unknown') { Append-Log $el.TbPolicyLog "[account] $($plan.Message)"; return }
    if ($plan.Action -eq 'Conflict') {
        $owner = if ($script:userNames[$plan.OwnerUrn]) { $script:userNames[$plan.OwnerUrn] } else { $plan.OwnerUrn }
        $where = Format-ClaimReach -AllComputers $plan.OwnerEverywhere -DeviceUrns $plan.OwnerDevices -Names $script:deviceNames
        $on    = if ($where) { " on $where" } else { '' }
        Append-Log $el.TbPolicyLog "[account] Not published. The account name '$User' is already assigned to $owner$on. Choose another username or edit that policy."
        return
    }
    $reach = Format-ClaimReach -AllComputers $plan.AllComputers -DeviceUrns $plan.DeviceUrns -Names $script:deviceNames `
        -Tags $plan.Tags -OrgUnits $plan.OrgUnits
    if ($plan.Changes) {
        $ask = "The account '$User' already exists in the domain with other settings (groups: $($plan.CurrentGroups -join ', ')). The new settings (groups: $($Groups -join ', ')) will apply to: $reach. Continue?"
        if ([Windows.MessageBox]::Show($window, $ask, 'Create the account', 'YesNo', 'Warning') -ne 'Yes') {
            Append-Log $el.TbPolicyLog "[account] Cancelled. Nothing was published."
            return
        }
    }
    $json = New-ClaimPolicyJson -Username $User -Subject $Subject -FullName $FullName -Groups $Groups `
        -PwNeverExpires $PwNeverExpires -Scope $plan.Scope -Version $plan.Version
    Append-Log $el.TbPolicyLog "[account] publishing the account '$User' for $Subject..."
    if (Publish-Policy -Platform 'windows' -Json $json) {
        Append-Log $el.TbPolicyLog "[account] '$User' now applies to: $reach (policy version $($plan.Version)). The account is created there within about two minutes. After that the person can sign in with their security key."
    } else {
        Append-Log $el.TbPolicyLog "[account] Nothing was changed. If someone else changed this account at the same moment, click Publish again."
    }
}

function Set-PolicyTemplate {
    param([string]$Name)
    $tpl = switch ($Name) {
        'Registry value' { @'
{
  "policy_id": "security/example-registry",
  "display_name": "Example registry value",
  "version": 1,
  "scope": {},
  "settings": [],
  "enforcement": "Enforce",
  "windows": {
    "registry": [
      { "hive": "LocalMachine", "key": "SOFTWARE\\Policies\\DDS\\Example", "name": "Enabled", "value": { "Dword": 1 }, "action": "Set" }
    ]
  }
}
'@ }
        'Service config' { @'
{
  "policy_id": "services/example",
  "display_name": "Example service config",
  "version": 1,
  "scope": {},
  "settings": [],
  "enforcement": "Enforce",
  "windows": {
    "services": [
      { "name": "RemoteRegistry", "start_type": "Disabled", "action": "Stop" }
    ]
  }
}
'@ }
        'Password policy' { @'
{
  "policy_id": "security/password-policy",
  "display_name": "Password policy",
  "version": 1,
  "scope": {},
  "settings": [],
  "enforcement": "Enforce",
  "windows": {
    "password_policy": { "min_length": 12, "max_age_days": 90, "complexity_required": true, "lockout_threshold": 5, "lockout_duration_minutes": 15 }
  }
}
'@ }
        'Local account' { @'
{
  "policy_id": "windows/account/svc-example",
  "display_name": "Local account: svc-example",
  "version": 1,
  "scope": {},
  "settings": [],
  "enforcement": "Enforce",
  "windows": {
    "local_accounts": [
      { "username": "svc-example", "action": "Create", "full_name": "Example Service Account", "groups": ["Users"], "password_never_expires": true }
    ]
  }
}
'@ }
        default { '' }
    }
    $el.TbPolicyJson.Text = $tpl
}

# ---- Enroll a brand-new person by name (bare enroll; works from any account) ----
$script:npProc  = $null
$script:npTimer = $null
$script:npLog   = ''
$script:npPos   = 0
$script:npUrn   = ''
$script:npReason = ''

function Start-EnrollNewPerson {
    if ($script:npProc -and -not $script:npProc.HasExited) {
        Append-Log $el.TbPolicyLog "[enroll] a registration is already in progress."
        return
    }
    if (-not (Test-Path $EnrollUserBin)) {
        $el.TbEnrollNpStatus.Text = "dds-enroll-user.exe not found -- reinstall the MSI."
        return
    }
    $user = ([string]$el.TbAcctUser.Text).Trim()
    $full = ([string]$el.TbAcctFullName.Text).Trim()
    if ($user.Length -lt 1 -or $user.Length -gt 20 -or ($user -notmatch '^[A-Za-z0-9._-]+$') -or $user.EndsWith('.')) {
        $el.TbEnrollNpStatus.Text = "Enter a valid Windows username first (1-20 chars: letters, numbers, . - _; no spaces)."
        return
    }
    if (-not $full) {
        $el.TbEnrollNpStatus.Text = "Enter the person's full name first (it becomes the DDS user's name)."
        return
    }
    $script:npUrn = ''
    $script:npReason = ''
    $script:npLog = Join-Path $env:TEMP ("dds-newperson-{0:yyyyMMdd-HHmmss-fff}.log" -f (Get-Date))
    $script:npPos = 0
    $el.TbEnrollNpStatus.Text = "Ask $full to plug in THEIR security key and touch it when the Windows prompt appears..."
    Append-Log $el.TbPolicyLog "[enroll] registering new person '$full' (username $user) -- waiting for their key touch..."
    try {
        $script:npProc = Start-Process -FilePath $EnrollUserBin `
            -ArgumentList (Join-ProcessArguments @('--new-user', '--label', $user, '--display-name', $full)) `
            -RedirectStandardOutput $script:npLog -NoNewWindow -PassThru
        # Retain the process handle while the child is alive so $npProc.ExitCode
        # is readable after exit -- a redirected Start-Process -PassThru object
        # drops its handle on Windows PowerShell 5.1 and ExitCode reads $null.
        try { $null = $script:npProc.Handle } catch { }
    } catch {
        $el.TbEnrollNpStatus.Text = "Could not start enrollment: $($_.Exception.Message)"
        return
    }
    Update-AccountSteps   # locks the combo + Approve + Register while the key touch is pending
    $script:npTimer = New-Object System.Windows.Threading.DispatcherTimer
    $script:npTimer.Interval = [TimeSpan]::FromMilliseconds(500)
    $script:npTimer.Add_Tick({ Tick-EnrollNewPerson })
    $script:npTimer.Start()
}

# Drain any newly-written NDJSON lines from the new-person enroll log and
# fold them into UI/status state. Factored out of Tick-EnrollNewPerson so the
# exit branch can drain ONE more time after the process has exited (see the
# race note there).
function Read-NpLog {
    param([switch]$Final)
    $new = Read-NdjsonLog -Path $script:npLog -Position $script:npPos -Final:$Final
    $script:npPos = $new.Position
    foreach ($obj in $new.Events) {
        switch (Get-DdsProp $obj 'phase' '') {
            'touch1_prompt' { $el.TbEnrollNpStatus.Text = "Touch the security key now..." }
            'key_made'      { $el.TbEnrollNpStatus.Text = "Key registered; sending it to DDS..." }
            'enroll_posted' { $script:npUrn = [string](Get-DdsProp $obj 'urn' ''); Append-Log $el.TbPolicyLog "[enroll] enrolled: $script:npUrn" }
            'error'         {
                $script:npReason = ConvertTo-FriendlyDdsError (Get-DdsProp $obj 'message' '')
                Append-Log $el.TbPolicyLog "[enroll] error: $script:npReason"
            }
        }
    }
}

function Tick-EnrollNewPerson {
    Read-NpLog
    # Guard on the timer still existing so a re-entrant tick queued before the
    # first nulls it can't call .Stop() on $null (the post-success crash guard,
    # matching the join/device/enroll ticks).
    if ($script:npTimer -and $script:npProc -and $script:npProc.HasExited) {
        # Race fix: dds-enroll-user.exe flushes its terminal 'enroll_posted' line
        # and exits back-to-back (DdsEnrollUser.cpp emit+flush then return 0), so
        # the process can exit in the window BETWEEN the drain above and this
        # HasExited check -- leaving $npUrn unset and a server-side-successful
        # registration misreported as "did not complete". HasExited guarantees
        # stdout is flushed and closed, so one final drain captures the last line
        # before we judge the outcome.
        Read-NpLog -Final
        $script:npTimer.Stop(); $script:npTimer = $null
        $el.BtnEnrollNewPerson.IsEnabled = $true
        # Success is signalled by the terminal 'enroll_posted' line captured
        # above (the helper emits it iff the server accepted the enrollment and
        # then exits 0 -- see DdsEnrollUser.cpp). Gate on that flag, NOT on
        # ExitCode: a redirected Start-Process -PassThru can read back a $null
        # ExitCode on PS 5.1 (the .Handle touch at launch mitigates it, but the
        # drained flag is the authoritative server-success signal regardless).
        if ($script:npUrn) {
            $el.TbClaimSubject.Text = $script:npUrn
            $script:approvedUrn = ''   # a freshly-registered person still needs approval
            $el.TbEnrollNpStatus.Text = "Registered. Now do step 4: Approve (touch the ADMIN key), then step 5: Create the account."
            Append-Log $el.TbPolicyLog "[enroll] DONE. Next: step 4 Approve '$($el.TbAcctUser.Text)', then step 5 Create."
            Load-EnrolledUsers | Out-Null
            Update-AccountSteps
        } else {
            $el.TbEnrollNpStatus.Text = Get-HelperFailureText -What 'The registration was not completed.' -ExitCode $script:npProc.ExitCode -Reason $script:npReason
        }
        Update-AccountSteps   # re-enable the combo/Register/steps now that the ceremony finished
        if ($script:npLog -and (Test-Path $script:npLog)) { Remove-Item -Force -ErrorAction SilentlyContinue $script:npLog }
    }
}

# ---- Authorize THIS machine to publish (admin vouch of the node URN) ----
$script:authProc  = $null
$script:authTimer = $null
$script:authLog   = ''
$script:authPos   = 0
$script:authOk    = $false
$script:authReason = ''

function Start-AuthorizeMachine {
    if ($script:authProc -and -not $script:authProc.HasExited) { return }
    if (-not (Test-Path $EnrollUserBin)) {
        $el.TbPubStatus.Text = "dds-enroll-user.exe not found -- reinstall the MSI."
        return
    }
    if (-not $script:pubNodeUrn) {
        Refresh-PublisherStatus
        if (-not $script:pubNodeUrn) { $el.TbPubStatus.Text = "Machine ID not known yet -- click Re-check, then try again."; return }
    }
    $urn = $script:pubNodeUrn
    if (-not (Test-DdsIdSafe $urn)) { $el.TbPubStatus.Text = Get-UnsafeIdText; return }
    $purpose = 'dds:policy-publisher-windows'
    $script:authLog = Join-Path $env:TEMP ("dds-authorize-{0:yyyyMMdd-HHmmss-fff}.log" -f (Get-Date))
    $script:authPos = 0
    $script:authOk  = $false
    $script:authReason = ''
    $el.TbPubStatus.Text = "Touch your admin security key when the Windows prompt appears to authorize this machine..."
    Append-Log $el.TbPolicyLog "[authorize] vouching this machine for $purpose -- waiting for admin key touch..."
    try {
        $script:authProc = Start-Process -FilePath $EnrollUserBin `
            -ArgumentList (Join-ProcessArguments @('--vouch', '--subject-urn', $urn, '--purpose', $purpose)) `
            -RedirectStandardOutput $script:authLog -NoNewWindow -PassThru
        # Retain the process handle while the child is alive so $authProc.ExitCode
        # is readable after exit -- a redirected Start-Process -PassThru object
        # drops its handle on Windows PowerShell 5.1 and ExitCode reads $null.
        try { $null = $script:authProc.Handle } catch { }
    } catch {
        $el.TbPubStatus.Text = "Could not start authorization: $($_.Exception.Message)"
        return
    }
    $el.BtnPubAuthorize.IsEnabled = $false
    $script:authTimer = New-Object System.Windows.Threading.DispatcherTimer
    $script:authTimer.Interval = [TimeSpan]::FromMilliseconds(500)
    $script:authTimer.Add_Tick({ Tick-AuthorizeMachine })
    $script:authTimer.Start()
}

# Drain any newly-written NDJSON lines from the authorize log and fold them
# into UI/status state. Factored out so the exit branch can drain ONE more
# time after the process has exited (see the race note in Tick-AuthorizeMachine).
function Read-AuthLog {
    param([switch]$Final)
    $new = Read-NdjsonLog -Path $script:authLog -Position $script:authPos -Final:$Final
    $script:authPos = $new.Position
    foreach ($obj in $new.Events) {
        switch (Get-DdsProp $obj 'phase' '') {
            'touch_prompt' { $el.TbPubStatus.Text = "Touch your admin security key now..." }
            'asserted'     { $el.TbPubStatus.Text = "Admin key verified; submitting authorization..." }
            'vouched'      { $script:authOk = $true; Append-Log $el.TbPolicyLog "[authorize] vouched by $(Get-DdsProp $obj 'admin_urn' '')" }
            'error'        {
                $script:authReason = ConvertTo-FriendlyDdsError (Get-DdsProp $obj 'message' '')
                Append-Log $el.TbPolicyLog "[authorize] error: $script:authReason"
            }
        }
    }
}

function Tick-AuthorizeMachine {
    Read-AuthLog
    if ($script:authTimer -and $script:authProc -and $script:authProc.HasExited) {
        # Race fix: dds-enroll-user.exe flushes its terminal 'vouched' line and
        # exits back-to-back (DdsEnrollUser.cpp emit+flush then return 0), so the
        # process can exit in the window BETWEEN the drain above and this
        # HasExited check -- leaving $authOk false and a server-side-successful
        # vouch misreported as "did not complete". HasExited guarantees stdout is
        # flushed and closed, so one final drain captures the last line before we
        # judge the outcome.
        Read-AuthLog -Final
        $script:authTimer.Stop(); $script:authTimer = $null
        $el.BtnPubAuthorize.IsEnabled = $true
        # Success is signalled by the terminal 'vouched' line captured above
        # (emitted iff the server accepted the vouch, then exit 0). Gate on that
        # flag, NOT on ExitCode -- see the note in Tick-EnrollNewPerson.
        if ($script:authOk) {
            Append-Log $el.TbPolicyLog "[authorize] DONE -- this machine can now publish policy."
            Refresh-PublisherStatus
        } else {
            $el.TbPubStatus.Text = Get-HelperFailureText -What 'The authorization was not completed.' -ExitCode $script:authProc.ExitCode -Reason $script:authReason
        }
        if ($script:authLog -and (Test-Path $script:authLog)) { Remove-Item -Force -ErrorAction SilentlyContinue $script:authLog }
    }
}

# ---- Approve (admin-vouch) the selected person for dds:session, in-console ----
# Same admin ceremony the tray's "Approve Enrollments" runs, via the generic
# dds-enroll-user.exe --vouch mode (subject = the person's URN, purpose =
# dds:session). Mirrors Start-AuthorizeMachine, including the PS 5.1 .Handle
# quirk fix + post-exit final drain + flag-primary success gate.
$script:apProc      = $null
$script:apTimer     = $null
$script:apLog       = ''
$script:apPos       = 0
$script:apOk        = $false
$script:apReason    = ''
$script:apVouchJti  = ''   # jti of the approval vouch (for peer replication-confirm)
$script:apSubject   = ''   # subject URN captured at approve LAUNCH (bind success to this)
$script:approvedUrn = ''   # URN approved (or known-approved) for the current subject

# Enable/lock the numbered account steps from the current state: Approve unlocks
# once there is a subject; Create unlocks once that subject has been approved.
function Update-AccountSteps {
    $subj = ([string]$el.TbClaimSubject.Text).Trim()
    $user = ([string]$el.TbAcctUser.Text).Trim()
    $busy = (($script:apProc -and -not $script:apProc.HasExited) -or ($script:npProc -and -not $script:npProc.HasExited))
    # While a register/approve ceremony is in flight, lock everything that could
    # change the subject mid-touch -- otherwise a combo switch or a second
    # Register could approve/create the WRONG person (the touch is asynchronous).
    if ($el.BtnEnrollNewPerson)  { $el.BtnEnrollNewPerson.IsEnabled  = (-not $busy) }
    if ($el.CbClaimSubject)      { $el.CbClaimSubject.IsEnabled      = (-not $busy) }
    if ($el.BtnLoadUsers)        { $el.BtnLoadUsers.IsEnabled        = (-not $busy) }
    if ($el.BtnApproveNewPerson) { $el.BtnApproveNewPerson.IsEnabled = ($subj.Length -gt 0) -and (-not $busy) }
    # Create needs an approved subject AND a Windows username (the local account
    # name). Picking an already-enrolled DDS user fills only the URN, so require
    # the username here rather than failing with "username required" on click.
    if ($el.BtnCreateAccount)    { $el.BtnCreateAccount.IsEnabled    = ($subj.Length -gt 0) -and ($user.Length -gt 0) -and ($script:approvedUrn -eq $subj) -and (-not $busy) }
}

function Read-ApLog {
    param([switch]$Final)
    $new = Read-NdjsonLog -Path $script:apLog -Position $script:apPos -Final:$Final
    $script:apPos = $new.Position
    foreach ($obj in $new.Events) {
        switch (Get-DdsProp $obj 'phase' '') {
            'touch_prompt' { $el.TbApproveNpStatus.Text = "Touch the ADMIN security key now..." }
            'asserted'     { $el.TbApproveNpStatus.Text = "Admin key verified; submitting approval..." }
            'vouched'      {
                $script:apOk = $true
                $script:apVouchJti = [string](Get-DdsProp $obj 'jti' '')
                Append-Log $el.TbPolicyLog "[approve] approved by $(Get-DdsProp $obj 'admin_urn' '')"
            }
            'error'        {
                $script:apReason = ConvertTo-FriendlyDdsError (Get-DdsProp $obj 'message' '')
                Append-Log $el.TbPolicyLog "[approve] error: $script:apReason"
            }
        }
    }
}

function Start-ApproveNewPerson {
    if ($script:apProc -and -not $script:apProc.HasExited) { return }
    if (-not (Test-Path $EnrollUserBin)) {
        $el.TbApproveNpStatus.Text = "dds-enroll-user.exe not found -- reinstall the MSI."
        return
    }
    $subj = ([string]$el.TbClaimSubject.Text).Trim()
    if ($subj.Length -lt 1) {
        $el.TbApproveNpStatus.Text = "Register the person's key first (step 2), or pick an enrolled person, so there is someone to approve."
        return
    }
    if (-not (Test-DdsIdSafe $subj)) { $el.TbApproveNpStatus.Text = Get-UnsafeIdText; return }
    $script:apSubject = $subj   # bind the eventual approval to THIS subject, not the live box
    $purpose = 'dds:session'
    $script:apLog = Join-Path $env:TEMP ("dds-approve-{0:yyyyMMdd-HHmmss-fff}.log" -f (Get-Date))
    $script:apPos = 0
    $script:apOk  = $false
    $script:apReason = ''
    $el.TbApproveNpStatus.Text = "Touch the ADMIN security key when the Windows prompt appears to approve this person..."
    Append-Log $el.TbPolicyLog "[approve] admin-vouching $subj ($purpose) -- waiting for admin key touch..."
    try {
        $script:apProc = Start-Process -FilePath $EnrollUserBin `
            -ArgumentList (Join-ProcessArguments @('--vouch', '--subject-urn', $subj, '--purpose', $purpose)) `
            -RedirectStandardOutput $script:apLog -NoNewWindow -PassThru
        # Retain the process handle while the child is alive so $apProc.ExitCode
        # is readable after exit (redirected Start-Process -PassThru drops it on
        # Windows PowerShell 5.1 and ExitCode reads $null).
        try { $null = $script:apProc.Handle } catch { }
    } catch {
        $el.TbApproveNpStatus.Text = "Could not start approval: $($_.Exception.Message)"
        return
    }
    Update-AccountSteps   # locks Approve + the combo + Register while the touch is pending
    $script:apTimer = New-Object System.Windows.Threading.DispatcherTimer
    $script:apTimer.Interval = [TimeSpan]::FromMilliseconds(500)
    $script:apTimer.Add_Tick({ Tick-ApproveNewPerson })
    $script:apTimer.Start()
}

function Tick-ApproveNewPerson {
    Read-ApLog
    if ($script:apTimer -and $script:apProc -and $script:apProc.HasExited) {
        # Final drain after exit: the helper flushes the terminal 'vouched' line
        # then exits back-to-back. Gate on the drained flag, not ExitCode.
        Read-ApLog -Final
        $script:apTimer.Stop(); $script:apTimer = $null
        if ($script:apOk) {
            # Bind to the subject captured at LAUNCH (inputs were locked against
            # change during the touch, but be explicit): the person we vouched.
            $script:approvedUrn = $script:apSubject
            $u = ([string]$el.TbAcctUser.Text).Trim()
            Append-Log $el.TbPolicyLog "[approve] DONE -- $($script:approvedUrn) is approved."
            # Confirm the approval vouch actually replicated to a peer
            # before telling the operator it's done (bulletproofing: the
            # approval must reach the machine the person will sign in on).
            if ($script:apVouchJti) {
                $el.TbApproveNpStatus.Text = "Approved. Checking that other nodes have it..."
                $conf = Confirm-Replication -Jtis @($script:apVouchJti)
                Append-Log $el.TbPolicyLog "[approve] $($conf.Message)"
                $el.TbApproveNpStatus.Text = if ($u) { "Approved. $($conf.Message) Now do step 5: 'Publish -- create this account'." } else { "Approved. $($conf.Message) Enter a Windows username in step 1, then do step 5 (Create)." }
            } else {
                $el.TbApproveNpStatus.Text = if ($u) { "Approved. Now do step 5: 'Publish -- create this account'." } else { "Approved. Enter a Windows username in step 1, then do step 5 (Create)." }
            }
            Load-EnrolledUsers | Out-Null
        } else {
            $el.TbApproveNpStatus.Text = Get-HelperFailureText -What 'The approval was not completed.' -ExitCode $script:apProc.ExitCode -Reason $script:apReason
        }
        Update-AccountSteps
        if ($script:apLog -and (Test-Path $script:apLog)) { Remove-Item -Force -ErrorAction SilentlyContinue $script:apLog }
    }
}

# ── Manage people & admins page ───────────────────────────────────
# All actions here are admin ceremonies (touch the ADMIN key) followed
# by a peer replication-confirm so nothing is reported "done" until it
# has actually propagated (or we've told the operator no peer was online
# to confirm against). Each ceremony writes a journal so a crash mid-
# flow is recoverable on next launch (see Resume-PendingJournals).
$script:mgUsers   = @()   # last-loaded enrolled users (objects)
$script:mgAdmins  = @()   # last-loaded admin roots (objects)
$script:mgProc    = $null # in-flight offboard/admin ceremony process
$script:mgTimer   = $null
$script:mgLog     = ''
$script:mgPos     = 0
$script:mgResult  = $null # parsed 'revoked'/'vouched' body from the ceremony
$script:mgReason  = ''    # why the ceremony failed, as shown to the person
$script:mgFlow    = ''    # journal flow name of the in-flight ceremony
$script:mgLabel   = ''    # the name the in-flight ceremony is about
$script:mgSentinelMade = $false  # this window opened admin setup for a request

# The node asks for this file before it registers an administrator, so that
# only somebody who may write its data folder can start that.
function Open-AdminRequest {
    $sentinel = Join-Path $NodeData '.bootstrap'
    $script:mgSentinelMade = $false
    if (Test-Path $sentinel) { return }
    New-Item -ItemType File -Path $sentinel -ErrorAction Stop | Out-Null
    $script:mgSentinelMade = $true
}

# After a request that did not happen: leave admin setup as it was found.
function Close-AdminRequest {
    if (-not $script:mgSentinelMade) { return }
    Remove-Item -Force -ErrorAction SilentlyContinue (Join-Path $NodeData '.bootstrap')
    $script:mgSentinelMade = $false
}

function Enter-ManagePage {
    Resume-PendingLifecycleJournals
    Load-ManageUsers
    Load-ManageAdmins
}

# Bulletproofing: on entry, detect any lifecycle ceremony that was
# interrupted (the console crashed/closed between the admin touch and
# the confirm/clear). For a journal that reached 'published' we already
# have the token JTIs, so re-run the peer-confirm and clear it. For one
# that only reached 'started', warn the operator that the action may not
# have completed so they can verify (re-running it is safe — offboard is
# idempotent, re-approve is a no-op).
function Resume-PendingLifecycleJournals {
    foreach ($flow in @('offboard','make-admin','remove-admin','request-admin','renew-admin')) {
        $j = Read-Journal -Flow $flow
        if (-not $j) { continue }
        if ($j.status -eq 'published' -and $j.jtis) {
            Append-Log $el.TbMgLog "[resume] a previous '$flow' completed but wasn't confirmed; re-checking replication..."
            # Single quick probe on the page-open hot path so the UI isn't
            # frozen by the full retry loop (this runs on the dispatcher thread).
            $conf = Confirm-Replication -Jtis @($j.jtis) -Retries 1
            $el.TbMgReplStatus.Text = "Recovered '$flow': $($conf.Message)"
            Append-Log $el.TbMgLog "[resume] $($conf.Message)"
            Clear-Journal -Flow $flow
        } elseif ($j.status -eq 'started' -and $flow -eq 'renew-admin') {
            Append-Log $el.TbMgLog "[resume] a renewal of administrator rights was interrupted. Click 'Renew my admin rights' again (it's safe to repeat)."
            Clear-Journal -Flow $flow
        } elseif ($j.status -eq 'started') {
            Append-Log $el.TbMgLog "[resume] a previous '$flow' for '$($j.label)' was interrupted before it finished. Verify the person's status below and re-run if needed (it's safe to repeat)."
            Clear-Journal -Flow $flow
        } else {
            Clear-Journal -Flow $flow
        }
    }
}

function Get-SelectedMgUser  { if ($el.LbMgUsers.SelectedIndex -ge 0 -and $el.LbMgUsers.SelectedIndex -lt $script:mgUsers.Count) { return $script:mgUsers[$el.LbMgUsers.SelectedIndex] } return $null }
function Get-SelectedMgAdmin { if ($el.LbMgAdmins.SelectedIndex -ge 0 -and $el.LbMgAdmins.SelectedIndex -lt $script:mgAdmins.Count) { return $script:mgAdmins[$el.LbMgAdmins.SelectedIndex] } return $null }

function Load-ManageUsers {
    try {
        $inc = if ($el.CbMgShowRevoked.IsChecked) { '1' } else { '0' }
        $list = ConvertFrom-DdsList -Name 'users' -IdField 'subject_urn' -Json (Invoke-DdsNodeGet -Path ("/v1/enrolled-users?device_urn=&include_revoked={0}" -f $inc))
        $script:mgUsers = @()
        $el.LbMgUsers.Items.Clear()
        foreach ($u in $list.Items) {
            $status = if ($u.revoked) { 'REMOVED' } elseif ($u.vouched) { 'active' } else { 'pending approval' }
            $script:mgUsers += $u
            [void]$el.LbMgUsers.Items.Add(("[{0,-16}] {1}  {2}" -f $status, $u.display_name, $u.subject_urn))
        }
        if ($list.Problem) { Append-Log $el.TbMgLog "[people] The list of people could not be loaded. $($list.Problem)" }
        else               { Append-Log $el.TbMgLog ("[people] loaded {0} user(s)" -f $script:mgUsers.Count) }
        if ($list.LeftOut) { Append-Log $el.TbMgLog "[people] $($list.LeftOut)" }
    } catch {
        Append-Log $el.TbMgLog "[people] The list of people could not be loaded. Is the DdsNode service running? ($($_.Exception.Message))"
    }
    Update-ManageButtons
}

function Load-ManageAdmins {
    try {
        $list = ConvertFrom-DdsList -Name 'roots' -IdField 'urn' -Json (Invoke-DdsNodeGet -Path '/v1/admin/roots')
        $script:mgAdmins = @()
        $el.LbMgAdmins.Items.Clear()
        foreach ($r in $list.Items) {
            $tag = if ($r.is_bootstrap) { 'founding admin' } else { 'admin' }
            $nm  = if ($r.display_name) { $r.display_name } else { '(unnamed)' }
            $script:mgAdmins += $r
            [void]$el.LbMgAdmins.Items.Add(("[{0,-14}] {1}  {2}" -f $tag, $nm, $r.urn))
        }
        $note = Get-AdminsText -Roots $script:mgAdmins
        $el.TbMgAdminNote.Text = $note.Text
        $el.TbMgAdminNote.Foreground = ConvertTo-Brush $(if ($note.Soon) { '#B33A00' } else { '#555555' })
        if ($list.Problem) { Append-Log $el.TbMgLog "[admins] The list of administrators could not be loaded. $($list.Problem)" }
        else               { Append-Log $el.TbMgLog ("[admins] loaded {0} administrator(s)" -f $script:mgAdmins.Count) }
        if ($list.LeftOut) { Append-Log $el.TbMgLog "[admins] $($list.LeftOut)" }
    } catch {
        Append-Log $el.TbMgLog "[admins] The list of administrators could not be loaded. Is the DdsNode service running? ($($_.Exception.Message))"
    }
    Update-ManageButtons
}

function Update-ManageButtons {
    $busy = ($script:mgProc -and -not $script:mgProc.HasExited)
    $u = Get-SelectedMgUser
    $a = Get-SelectedMgAdmin
    if ($el.BtnMgOffboard)    { $el.BtnMgOffboard.IsEnabled    = (-not $busy) -and ($null -ne $u) -and (-not $u.revoked) }
    if ($el.BtnMgMakeAdmin)   { $el.BtnMgMakeAdmin.IsEnabled   = (-not $busy) -and (Test-CanMakeAdmin -Person $u -Admins $script:mgAdmins) }
    if ($el.BtnMgRemoveAdmin) { $el.BtnMgRemoveAdmin.IsEnabled = (-not $busy) -and ($null -ne $a) -and (-not $a.is_bootstrap) }
    if ($el.BtnMgRequestAdmin)  { $el.BtnMgRequestAdmin.IsEnabled  = (-not $busy) }
    if ($el.BtnMgRenewAdmin)    { $el.BtnMgRenewAdmin.IsEnabled    = (-not $busy) }
    if ($el.BtnMgRefreshUsers)  { $el.BtnMgRefreshUsers.IsEnabled  = (-not $busy) }
    if ($el.BtnMgRefreshAdmins) { $el.BtnMgRefreshAdmins.IsEnabled = (-not $busy) }
    if ($el.LbMgUsers)  { $el.LbMgUsers.IsEnabled  = (-not $busy) }
    if ($el.LbMgAdmins) { $el.LbMgAdmins.IsEnabled = (-not $busy) }
}

# Run an admin ceremony (offboard = revoke-vouch, promote/remove admin =
# vouch/revoke-vouch with purpose dds:admin) via dds-enroll-user.exe,
# tail its NDJSON, then confirm replication of the resulting token(s).
# $Kind: 'offboard' | 'make-admin' | 'remove-admin' | 'request-admin' | 'renew-admin'
# 'request-admin' has no subject: this PC makes a new ID, for $Label.
# 'renew-admin' has none either: it is about the administrator of this PC.
function Start-ManageCeremony {
    param([string]$Kind, [string]$SubjectUrn, [string]$Label)
    if ($script:mgProc -and -not $script:mgProc.HasExited) { return }
    if (-not (Test-Path $EnrollUserBin)) { Append-Log $el.TbMgLog "dds-enroll-user.exe not found -- reinstall the MSI."; return }
    if ($Kind -ne 'request-admin' -and $Kind -ne 'renew-admin') {
        if (-not $SubjectUrn) { Append-Log $el.TbMgLog "no subject selected."; return }
        if (-not (Test-DdsIdSafe $SubjectUrn)) { $el.TbMgReplStatus.Text = Get-UnsafeIdText; return }
    }

    $script:mgFlow   = "$Kind"
    $script:mgLabel  = $Label
    $script:mgResult = $null
    $script:mgReason = ''
    $script:mgLog = Join-Path $env:TEMP ("dds-manage-{0:yyyyMMdd-HHmmss-fff}.log" -f (Get-Date))
    $script:mgPos = 0

    # Build the journal up front so a crash after the touch but before
    # confirm is recoverable.
    Write-Journal -Flow $Kind -State @{ status='started'; kind=$Kind; subject_urn=$SubjectUrn; label=$Label }

    switch ($Kind) {
        'offboard'     { $ceremony = @('--revoke-vouch', '--subject-urn', $SubjectUrn); $verb = 'Removing access for' }
        'make-admin'   { $ceremony = @('--vouch', '--subject-urn', $SubjectUrn, '--purpose', 'dds:admin'); $verb = 'Granting admin to' }
        'remove-admin' { $ceremony = @('--revoke-vouch', '--subject-urn', $SubjectUrn, '--purpose', 'dds:admin'); $verb = 'Removing admin from' }
        'request-admin' { $ceremony = @('--admin-request', '--label', $Label); $verb = 'Registering' }
        'renew-admin'  { $ceremony = @('--admin-renew'); $verb = 'Renewing the administrator of this PC' }
        default        { Append-Log $el.TbMgLog "unknown ceremony '$Kind'"; return }
    }
    $whose = if ($Kind -eq 'request-admin') { "the new admin's" } else { 'the ADMIN' }
    if ($Kind -eq 'renew-admin') { $whose = 'your own admin' }
    $el.TbMgReplStatus.Text = "$verb $Label -- touch $whose security key when the Windows prompt appears..."
    Append-Log $el.TbMgLog "[$Kind] $verb $Label $SubjectUrn -- waiting for a key touch..."
    try {
        $script:mgProc = Start-Process -FilePath $EnrollUserBin -ArgumentList (Join-ProcessArguments $ceremony) `
            -RedirectStandardOutput $script:mgLog -NoNewWindow -PassThru
        try { $null = $script:mgProc.Handle } catch { }  # PS 5.1 ExitCode quirk
    } catch {
        Append-Log $el.TbMgLog "[$Kind] could not start: $($_.Exception.Message)"
        Clear-Journal -Flow $Kind
        if ($Kind -eq 'request-admin') { Close-AdminRequest }
        return
    }
    Update-ManageButtons
    $script:mgTimer = New-Object System.Windows.Threading.DispatcherTimer
    $script:mgTimer.Interval = [TimeSpan]::FromMilliseconds(500)
    $script:mgTimer.Add_Tick({ Tick-ManageCeremony })
    $script:mgTimer.Start()
}

function Read-MgLog {
    param([switch]$Final)
    $new = Read-NdjsonLog -Path $script:mgLog -Position $script:mgPos -Final:$Final
    $script:mgPos = $new.Position
    foreach ($obj in $new.Events) {
        switch (Get-DdsProp $obj 'phase' '') {
            'touch_prompt' { $el.TbMgReplStatus.Text = if ($script:mgFlow -eq 'request-admin') { "Touch the new admin's security key now..." } else { "Touch the ADMIN security key now..." } }
            'asserted'     { $el.TbMgReplStatus.Text = "Admin key verified; submitting..." }
            'vouched'      { $script:mgResult = $obj; Append-Log $el.TbMgLog "[$($script:mgFlow)] server accepted (jti $(Get-DdsProp $obj 'jti' ''))" }
            'admin_created' { $script:mgResult = $obj; Append-Log $el.TbMgLog "[$($script:mgFlow)] this PC registered $(Get-DdsProp $obj 'urn' '')" }
            'renewed'      { $script:mgResult = ConvertFrom-DdsJson (Get-DdsProp $obj 'body' ''); Append-Log $el.TbMgLog "[$($script:mgFlow)] server renewed the registration" }
            'warning'      { Append-Log $el.TbMgLog "[$($script:mgFlow)] $(Get-DdsProp $obj 'message' '')" }
            'revoked'      {
                # 'body' carries the raw server JSON (revoked[], foreign[], demoted, published).
                $script:mgResult = ConvertFrom-DdsJson (Get-DdsProp $obj 'body' '')
                Append-Log $el.TbMgLog "[$($script:mgFlow)] server accepted revocation"
            }
            'error'        {
                $script:mgReason = ConvertTo-FriendlyDdsError (Get-DdsProp $obj 'message' '')
                Append-Log $el.TbMgLog "[$($script:mgFlow)] error: $script:mgReason"
            }
        }
    }
}

function Tick-ManageCeremony {
    Read-MgLog
    if ($script:mgTimer -and $script:mgProc -and $script:mgProc.HasExited) {
        Read-MgLog -Final   # final drain (helper flushes terminal line then exits)
        $script:mgTimer.Stop(); $script:mgTimer = $null
        Complete-ManageCeremony
        Update-ManageButtons
        if ($script:mgLog -and (Test-Path $script:mgLog)) { Remove-Item -Force -ErrorAction SilentlyContinue $script:mgLog }
    }
}

# After the ceremony process exits: judge success from the drained
# result (not ExitCode -- PS 5.1 redirected-PassThru quirk), collect the
# token JTIs to confirm, run the peer replication-confirm, update the
# journal, and refresh the lists.
function Complete-ManageCeremony {
    $flow = $script:mgFlow
    $res  = $script:mgResult
    if (-not $res) {
        $code = if ($script:mgProc) { $script:mgProc.ExitCode } else { $null }
        $el.TbMgReplStatus.Text = Get-HelperFailureText -What 'This was not completed.' -ExitCode $code -Reason $script:mgReason
        Write-Journal -Flow $flow -State @{ status='failed' }
        if ($flow -eq 'request-admin') { Close-AdminRequest }
        return
    }

    if ($flow -eq 'request-admin') {
        # Nothing to confirm yet: the ID counts once an administrator approves it.
        $script:mgSentinelMade = $false   # the node consumed it
        $urn = [string](Get-DdsProp $res 'urn' '')
        $el.TbMgRequestedId.Text = $urn
        $el.TbMgRequestedId.Visibility = 'Visible'
        $el.TbMgReplStatus.Text = Get-AdminRequestedText -Name $script:mgLabel
        Clear-Journal -Flow $flow
        Load-ManageUsers
        Load-ManageAdmins
        return
    }

    if ($flow -eq 'renew-admin') {
        # The node says itself how far the change got.
        $el.TbMgReplStatus.Text = Get-AdminRenewedText -Result $res
        Clear-Journal -Flow $flow
        Load-ManageUsers
        Load-ManageAdmins
        return
    }

    # Collect the JTIs to confirm on peers.
    $jtis = @()
    $summary = ''
    if ($flow -eq 'offboard' -or $flow -eq 'remove-admin') {
        if ($res.revoked) { $jtis = @($res.revoked | ForEach-Object { $_.revoke_jti }) }
        $foreignCount = if ($res.foreign) { @($res.foreign).Count } else { 0 }
        $summary = ("Revoked {0} grant(s)." -f (@($res.revoked).Count))
        if ($res.demoted_from_trusted_roots) { $summary += " Admin rights removed." }
        if ($foreignCount -gt 0) {
            $summary += (" NOTE: {0} grant(s) were issued by a DIFFERENT admin and must be revoked by THAT admin to fully complete removal." -f $foreignCount)
            foreach ($f in $res.foreign) { Append-Log $el.TbMgLog ("[$flow] still-active grant from other admin {0} (purpose {1})" -f $f.issuer, $f.purpose) }
        }
    } elseif ($flow -eq 'make-admin') {
        if ($res.jti) { $jtis = @($res.jti) }
        $summary = "Admin rights granted. They can approve people on the computer where their admin ID was made. An ID that was registered only for signing in cannot approve anybody."
    }

    Write-Journal -Flow $flow -State @{ status='published'; jtis=$jtis; summary=$summary }

    # Confirm replication against a peer.
    $el.TbMgReplStatus.Text = "$summary  Checking that other nodes have it..."
    $conf = Confirm-Replication -Jtis $jtis
    $el.TbMgReplStatus.Text = "$summary  $($conf.Message)"
    Append-Log $el.TbMgLog "[$flow] $($conf.Message)"

    # The change is durably committed locally either way; the journal is
    # cleared once we've reported (peer-confirmed or peer-unavailable),
    # since there is nothing left for a resume to finish.
    Clear-Journal -Flow $flow

    # Refresh so the lists reflect the new state.
    Load-ManageUsers
    Load-ManageAdmins
}

$el.BtnMgRefreshUsers.add_Click({ Load-ManageUsers })
$el.BtnMgRefreshAdmins.add_Click({ Load-ManageAdmins })
$el.CbMgShowRevoked.add_Click({ Load-ManageUsers })
$el.LbMgUsers.add_SelectionChanged({
    $u = Get-SelectedMgUser
    if ($u) {
        $st = if ($u.revoked) { 'Removed (offboarded)' } elseif ($u.vouched) { 'Active' } else { 'Pending approval' }
        $el.TbMgUserDetail.Text = "$($u.display_name)`nStatus: $st`n$($u.subject_urn)"
    } else { $el.TbMgUserDetail.Text = '(pick a person on the left)' }
    Update-ManageButtons
})
$el.LbMgAdmins.add_SelectionChanged({
    $a = Get-SelectedMgAdmin
    if ($a) {
        $nm = if ($a.display_name) { $a.display_name } else { '(unnamed)' }
        $kind = if ($a.is_bootstrap) { 'Founding admin (cannot be removed here)' } else { 'Administrator' }
        $el.TbMgAdminDetail.Text = "$nm`n$kind`n$($a.urn)"
    } else { $el.TbMgAdminDetail.Text = '(pick an admin on the left)' }
    Update-ManageButtons
})
$el.BtnMgOffboard.add_Click({
    $u = Get-SelectedMgUser
    if (-not $u) { return }
    $r = [Windows.MessageBox]::Show(
        "Remove all access for '$($u.display_name)'? Their security-key sign-in stops on new logons across the domain. Windows accounts already created are not deleted. Already-issued sessions remain valid until they expire (up to 24h).",
        "Confirm offboarding", 'YesNo', 'Warning')
    if ($r -ne 'Yes') { return }
    Start-ManageCeremony -Kind 'offboard' -SubjectUrn $u.subject_urn -Label $u.display_name
})
$el.BtnMgMakeAdmin.add_Click({
    $u = Get-SelectedMgUser
    if (-not $u) { return }
    # An administrator already is compared: nothing new is trusted.
    $question, $title = if (Test-IsAdminAlready -Person $u -Admins $script:mgAdmins) {
        (Get-AdminAgainQuestion -Name $u.display_name), 'Administrator for another year'
    } else {
        (Get-MakeAdminQuestion -Name $u.display_name -Urn $u.subject_urn), 'Compare the ID'
    }
    $r = [Windows.MessageBox]::Show($window, $question, $title, 'YesNo', 'Warning', 'No')
    if ($r -ne 'Yes') { return }
    Start-ManageCeremony -Kind 'make-admin' -SubjectUrn $u.subject_urn -Label $u.display_name
})
$el.BtnMgRequestAdmin.add_Click({
    if ($script:mgProc -and -not $script:mgProc.HasExited) { return }
    $name = ([string]$el.TbMgNewAdminName.Text).Trim()
    if (-not $name) { $el.TbMgReplStatus.Text = "Type the new admin's name first."; return }
    $r = [Windows.MessageBox]::Show($window,
        (Get-AdminRequestQuestion -Name $name),
        "Make this PC able to approve", 'YesNo', 'Question', 'No')
    if ($r -ne 'Yes') { return }
    $el.TbMgRequestedId.Visibility = 'Collapsed'
    try { Open-AdminRequest } catch {
        $el.TbMgReplStatus.Text = "This was not started: the DDS folder could not be written. Open DDS Console as administrator."
        Append-Log $el.TbMgLog "[request-admin] $($_.Exception.Message)"
        return
    }
    Start-ManageCeremony -Kind 'request-admin' -SubjectUrn '' -Label $name
})
$el.BtnMgRenewAdmin.add_Click({
    if ($script:mgProc -and -not $script:mgProc.HasExited) { return }
    $r = [Windows.MessageBox]::Show($window, (Get-RenewAdminQuestion),
        'Renew my admin rights', 'YesNo', 'Question', 'No')
    if ($r -ne 'Yes') { return }
    Start-ManageCeremony -Kind 'renew-admin' -SubjectUrn '' -Label ''
})
$el.BtnMgRemoveAdmin.add_Click({
    $a = Get-SelectedMgAdmin
    if (-not $a) { return }
    if ($a.is_bootstrap) { Append-Log $el.TbMgLog "[remove-admin] the founding admin can't be removed here."; return }
    $nm = if ($a.display_name) { $a.display_name } else { $a.urn }
    $r = [Windows.MessageBox]::Show(
        "Remove admin rights from '$nm'? They keep their own sign-in but can no longer approve/offboard others or publish policy. This revokes the dds:admin grant YOU issued; if another admin also granted it, that admin must revoke theirs too.",
        "Confirm remove admin", 'YesNo', 'Warning')
    if ($r -ne 'Yes') { return }
    Start-ManageCeremony -Kind 'remove-admin' -SubjectUrn $a.urn -Label $nm
})

# ── Decommission / leave domain page ──────────────────────────────
# Two facts shape this flow:
#   1. A machine cannot deliver its own revocation. A running node reads its
#      revocation list only at start, and a node that finds its own peer id
#      in that list refuses to start. So the console signs the revocation,
#      keeps the file OUTSIDE everything the wipe (or a later uninstall)
#      deletes, and tells the operator to import it on another machine.
#   2. domain_key.bin lives in node-data\, which the wipe deletes. The whole
#      domain depends on that key, so the wipe needs a checked copy and a
#      separate yes.
# Nothing is deleted until the copy and the revocation (if asked for) are
# both on disk. DdsConsole.LeaveDomain.Tests.ps1 runs these functions.
#
# Paths under the copy's folder are built with [IO.Path]::Combine: Join-Path
# throws in Windows PowerShell 5.1 when the drive (a USB stick) is gone.
$script:decomBackupDir      = ''
$script:decomRevocationFile = ''
$script:decomRevokedPeerId  = ''
$script:decomPeerId         = ''
$script:decomRunning        = $false

function Test-PathInside {
    param([string]$Path, [string]$Parent)
    $sep = [IO.Path]::DirectorySeparatorChar
    $a = [IO.Path]::GetFullPath($Path).TrimEnd('\', '/') + $sep
    $b = [IO.Path]::GetFullPath($Parent).TrimEnd('\', '/') + $sep
    return $a.StartsWith($b, [StringComparison]::OrdinalIgnoreCase)
}

# Byte-for-byte comparison (these files are a few KB). Missing, unreadable
# or empty files are never "the same".
function Test-SameContent {
    param([string]$PathA, [string]$PathB)
    try {
        $a = [Convert]::ToBase64String([IO.File]::ReadAllBytes($PathA))
        $b = [Convert]::ToBase64String([IO.File]::ReadAllBytes($PathB))
    } catch { return $false }
    return ($a.Length -gt 0 -and $a -ceq $b)
}

# How domain_key.bin is protected. The file is a CBOR map whose first entry
# is "v", the format version (dds-node/src/domain_store.rs, VERSION_*):
# 1 and 4 = plain, 2 and 5 = passphrase, 3 = security key.
function Get-DomainKeyProtection {
    param([string]$Path)
    try { $b = [IO.File]::ReadAllBytes($Path) } catch { return 'unknown' }
    if ($b.Length -lt 4 -or $b[1] -ne 0x61 -or $b[2] -ne 0x76) { return 'unknown' }
    switch ([int]$b[3]) {
        1       { return 'none' }
        4       { return 'none' }
        2       { return 'passphrase' }
        5       { return 'passphrase' }
        3       { return 'securitykey' }
        default { return 'unknown' }
    }
}

function Get-DomainKeyProtectionText {
    param([string]$Protection)
    switch ($Protection) {
        'none'        { return 'This key has no protection of its own: whoever gets the copy controls the domain.' }
        'passphrase'  { return 'The copy opens only with the passphrase set when the domain was created. Keep that too.' }
        'securitykey' { return 'The copy opens only with the security key used when the domain was created. Keep that too.' }
        default       { return 'Keep the passphrase or security key that belongs to it as well.' }
    }
}

# True when $BackupDir holds an exact copy of the domain key (and of
# domain.toml, which every command that uses the key also needs).
function Test-DomainKeyBackup {
    param([string]$SourceDir, [string]$BackupDir)
    if (-not $BackupDir) { return $false }
    foreach ($name in @('domain_key.bin', 'domain.toml')) {
        $src = [IO.Path]::Combine($SourceDir, $name)
        if ($name -eq 'domain.toml' -and -not (Test-Path -LiteralPath $src)) { continue }
        if (-not (Test-SameContent -PathA $src -PathB ([IO.Path]::Combine($BackupDir, $name)))) { return $false }
    }
    return $true
}

# Copy the domain key into a new folder under $TargetDir, check the copy,
# and return the new folder. Throws with a readable message otherwise.
function Save-DomainKeyBackup {
    param([string]$SourceDir, [string]$TargetDir, [string[]]$ForbiddenRoots)
    foreach ($root in $ForbiddenRoots) {
        if (Test-PathInside -Path $TargetDir -Parent $root) {
            throw "Leaving or uninstalling DDS deletes $root. Choose a folder somewhere else."
        }
    }
    # An uninstall also deletes this folder in every user profile.
    if (([IO.Path]::GetFullPath($TargetDir).TrimEnd('\', '/') + '\') -match '\\AppData\\Local\\DDS\\') {
        throw "Uninstalling DDS deletes $TargetDir. Choose a folder somewhere else."
    }
    $dir = [IO.Path]::Combine($TargetDir, ("DDS-domain-key-{0}-{1:yyyyMMdd-HHmmss}" -f $env:COMPUTERNAME, (Get-Date)))
    New-Item -ItemType Directory -Path $dir | Out-Null
    foreach ($name in @('domain_key.bin', 'domain.toml')) {
        $src = [IO.Path]::Combine($SourceDir, $name)
        if (Test-Path -LiteralPath $src) {
            Copy-Item -LiteralPath $src -Destination ([IO.Path]::Combine($dir, $name))
        }
    }
    if (-not (Test-DomainKeyBackup -SourceDir $SourceDir -BackupDir $dir)) {
        throw "The copy in $dir does not match the original. Do not rely on it."
    }
    return $dir
}

# What still stops the wipe, or '' when nothing does.
function Get-DecomBlocker {
    param([bool]$KeyHere, [bool]$BackupOk, [bool]$DeleteKeyTicked, [bool]$WipeTicked)
    if ($KeyHere -and -not $BackupOk)        { return 'Save a copy of the domain key first.' }
    if ($KeyHere -and -not $DeleteKeyTicked) { return 'Confirm that the copy of the domain key is in a safe place.' }
    if (-not $WipeTicked)                    { return 'Tick the last box to confirm the wipe.' }
    return ''
}

function Get-ResetArguments {
    param([string]$Script, [string]$InstallDir, [string]$DataDir, [switch]$DeleteDomainKey)
    # Start-Process joins these with spaces and quotes nothing by itself.
    $list = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$Script`"", '-Force',
              '-InstallRoot', "`"$($InstallDir.TrimEnd('\'))`"",
              '-DataRoot',    "`"$($DataDir.TrimEnd('\'))`"")
    if ($DeleteDomainKey) { $list += '-DeleteDomainKey' }
    return $list
}

# Run Windows PowerShell and return its exit code; with -OutFile the window
# is hidden and what it prints goes to that file. An unknown exit code
# counts as a failure, never as 0.
function Start-DdsPowerShell {
    param([string[]]$Arguments, [string]$OutFile = '')
    $sp = @{
        FilePath     = "$env:WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe"
        ArgumentList = $Arguments
        PassThru     = $true
        Wait         = $true
    }
    if ($OutFile) { $sp['NoNewWindow'] = $true; $sp['RedirectStandardOutput'] = $OutFile }
    $p = Start-Process @sp
    if ($null -eq $p.ExitCode) { return -1 }
    return [int]$p.ExitCode
}

# The script that signs the revocation in its own window. A visible window
# is needed for the security key prompt (see Run-JoinUnseal). dds-node reads
# the passphrase only from DDS_DOMAIN_PASSPHRASE and never asks for it, so
# the window asks and sets it for that one process.
function New-SelfRevocationPayload {
    param([string]$NodeExe, [string]$KeyFile, [string]$DomainFile, [string]$PeerId, [string]$OutFile, [string]$Protection)
    $ask = if ($Protection -eq 'passphrase' -or $Protection -eq 'unknown') { '$true' } else { '$false' }
    $text = @'
Write-Host 'Signing the revocation of this machine with the domain key.'
if (__ASK__) {
    $secure = Read-Host 'Domain key passphrase' -AsSecureString
    $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
    $env:DDS_DOMAIN_PASSPHRASE = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
    [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
} else {
    Write-Host 'If your security key blinks, touch it.'
}
$global:LASTEXITCODE = 1
& '__NODEBIN__' revoke-admission --domain-key '__KEY__' --domain '__DOMAIN__' --peer-id '__PEER__' --reason 'left the domain' --out '__OUT__'
$code = $LASTEXITCODE
if ($code -ne 0) {
    Write-Host ''
    Write-Host "=== Not signed (exit $code) ===" -ForegroundColor Red
    Read-Host 'Press Enter to close'
}
exit $code
'@
    # .Replace() and not -replace: '$' in a path is special to -replace.
    $text = $text.Replace('__ASK__',     $ask)
    $text = $text.Replace('__NODEBIN__', (ConvertTo-SingleQuotedLiteral $NodeExe))
    $text = $text.Replace('__KEY__',     (ConvertTo-SingleQuotedLiteral $KeyFile))
    $text = $text.Replace('__DOMAIN__',  (ConvertTo-SingleQuotedLiteral $DomainFile))
    $text = $text.Replace('__PEER__',    (ConvertTo-SingleQuotedLiteral $PeerId))
    $text = $text.Replace('__OUT__',     (ConvertTo-SingleQuotedLiteral $OutFile))
    return $text
}

# What the operator must do with the signed file. Shown in the log and saved
# next to the file, because the log is gone once the console is closed.
function Get-RevocationInstructions {
    param([string]$Computer, [string]$PeerId, [string]$File)
    $name = [IO.Path]::GetFileName($File)
    return @(
        "Revocation of $Computer (peer id $PeerId)",
        "",
        "The other machines in the domain keep trusting $Computer until one of them imports this file.",
        "From that machine it spreads to the others by itself.",
        "",
        "1. Copy this file to a machine that is still in the domain:",
        "     $File",
        "   Do not take domain_key.bin along.",
        "",
        "2. Import it there. After --in, write where you put the file.",
        "   Windows (PowerShell as administrator):",
        "     & `"C:\Program Files\DDS\bin\dds-node.exe`" import-revocation --data-dir `"C:\ProgramData\DDS\node-data`" --config `"C:\Program Files\DDS\config\node.toml`" --in `".\$name`"",
        "   Linux:",
        "     sudo dds-node import-revocation --data-dir /var/lib/dds/node --config /var/lib/dds/dds.toml --in ./$name",
        "   macOS:",
        "     sudo dds-node import-revocation --data-dir `"/Library/Application Support/DDS/node-data`" --config `"/Library/Application Support/DDS/dds.toml`" --in ./$name",
        "",
        "3. Restart DDS on that machine. It reads the list only when it starts.",
        "   Windows:  Restart-Service DdsNode -Force",
        "   Linux:    sudo systemctl restart dds-node",
        "   macOS:    sudo launchctl kickstart -k system/com.dds.node"
    )
}

function Get-LocalPeerId {
    try {
        $info = Invoke-DdsNodeGet -Path '/v1/node/info' | ConvertFrom-Json
        return [string]$info.peer_id
    } catch { return '' }
}

function Set-DecomStatus {
    param([string]$Text, [string]$Color = '#555555')
    $el.TbDecomStatus.Text = $Text
    $el.TbDecomStatus.Foreground = [Windows.Media.BrushConverter]::new().ConvertFromString($Color)
    # The steps below block this thread, so let the window draw the text now.
    # "Loaded" ranks after drawing and before input: clicks stay queued.
    try { [void]$window.Dispatcher.Invoke([Action]{ }, [Windows.Threading.DispatcherPriority]::Loaded) } catch { }
}

# While leaving runs, the window takes no clicks and can't be closed (see
# add_Closing below). Clicks made meanwhile wait in the queue; "Background"
# ranks after input, so they are dropped before the window opens up again.
function Set-DecomLock {
    param([bool]$Locked)
    if ($Locked) {
        $script:decomRunning = $true
        $window.IsEnabled = $false
    } else {
        try { [void]$window.Dispatcher.Invoke([Action]{ }, [Windows.Threading.DispatcherPriority]::Background) } catch { }
        $window.IsEnabled = $true
        $script:decomRunning = $false
    }
}

# What the page and the disk say right now.
function Get-DecomReadiness {
    $keyHere  = Test-Path -LiteralPath (Join-Path $NodeData 'domain_key.bin')
    $backupOk = $keyHere -and (Test-DomainKeyBackup -SourceDir $NodeData -BackupDir $script:decomBackupDir)
    $blocker  = Get-DecomBlocker -KeyHere $keyHere -BackupOk $backupOk `
        -DeleteKeyTicked ([bool]$el.CbDecomDeleteKey.IsChecked) -WipeTicked ([bool]$el.CbDecomConfirm.IsChecked)
    return [pscustomobject]@{ KeyHere = $keyHere; BackupOk = $backupOk; Blocker = $blocker }
}

function Update-DecomButton {
    $now = Get-DecomReadiness
    $el.CbDecomDeleteKey.IsEnabled = $now.BackupOk
    if (-not $now.BackupOk) {
        $el.CbDecomDeleteKey.IsChecked = $false
        if ($now.KeyHere -and $script:decomBackupDir) {
            $el.TbDecomKeyStatus.Text = "The copy can't be read any more: $script:decomBackupDir. Put the drive back or save a new copy."
        }
    }
    $el.BtnDecomRun.IsEnabled = ($now.Blocker -eq '')
}

function Enter-DecomPage {
    $keyFile = Join-Path $NodeData 'domain_key.bin'
    if (Test-Path -LiteralPath $keyFile) {
        $el.PnlDecomKey.Visibility = 'Visible'
        $el.TbDecomKeyProtect.Text = Get-DomainKeyProtectionText -Protection (Get-DomainKeyProtection -Path $keyFile)
        $el.CbDecomRevoke.IsEnabled = $true
        $el.TbDecomRevokeHelp.Text = "The signed file is saved next to the copy of the domain key. It has no effect until you import it on another machine of the domain; this page shows how. Until then the others keep trusting this machine's peer id, at most until its admission cert expires."
    } else {
        $el.PnlDecomKey.Visibility = 'Collapsed'
        $el.CbDecomRevoke.IsChecked = $false
        $el.CbDecomRevoke.IsEnabled = $false
        $el.TbDecomRevokeHelp.Text = "The domain key is not on this machine, so it cannot be signed here. Run 'dds-node revoke-admission' on the machine that has the key; the peer id to use is shown here after leaving. Until then the others keep trusting this machine, at most until its admission cert expires."
    }
    Update-DecomButton
}

function Select-DomainKeyBackupFolder {
    Add-Type -AssemblyName System.Windows.Forms
    $dlg = New-Object System.Windows.Forms.FolderBrowserDialog
    $dlg.Description = 'Where should the copy of the domain key go? A new folder is made there.'
    $dlg.ShowNewFolderButton = $true
    if ($dlg.ShowDialog() -ne [System.Windows.Forms.DialogResult]::OK) { return '' }
    return $dlg.SelectedPath
}

function Save-DecomKeyCopy {
    try {
        $target = Select-DomainKeyBackupFolder
        if (-not $target) { return }
        $script:decomBackupDir = Save-DomainKeyBackup -SourceDir $NodeData -TargetDir $target -ForbiddenRoots @($DataRoot, $InstallRoot)
        $el.TbDecomKeyStatus.Text = "Saved and checked: $script:decomBackupDir"
    } catch {
        $el.TbDecomKeyStatus.Text = "Not saved. $($_.Exception.Message)"
    }
    Update-DecomButton
}

function Show-DdsQuestion {
    param([string]$Text, [string]$Title)
    return ([Windows.MessageBox]::Show($Text, $Title, 'YesNo', 'Warning', 'No') -eq 'Yes')
}

# Ask before a new setup replaces the domain key that is on this machine
# (used by "Start a new domain" and by "Discard and start over"). Returns ''
# when there is no key or the operator agreed, otherwise the reason to show.
# Callers test for exactly '', so an unexpected result never means "agreed".
function Confirm-DomainKeyRemoval {
    $keyFile = Join-Path $NodeData 'domain_key.bin'
    if (-not (Test-Path -LiteralPath $keyFile)) { return '' }
    $kept  = 'Nothing was changed. The domain key is still on this machine.'
    $title = 'Delete the domain key?'

    # A setup that never finished leaves this marker, and a key that nobody
    # depends on yet. The marker can outlive a setup that did finish, so ask.
    if (Test-Path -LiteralPath (Join-Path $DataRoot 'bootstrap\.in-progress.json')) {
        if (Show-DdsQuestion -Title $title -Text "This also deletes the domain key that the interrupted setup made on this machine.`n`nThat is fine if no other machine has joined this domain. If one has, choose No and use 'Leave domain...' on the service status page: it saves a copy of the key first.`n`nDelete the domain key and start over?") { return '' }
        return $kept
    }

    if (-not (Show-DdsQuestion -Title $title -Text "This machine holds the domain key of an existing domain. A new domain replaces it.`n`nWithout that key nobody can revoke a machine or make new provision bundles for the existing domain again, and it cannot be recreated. So a copy must be saved first.`n`nThe other machines keep trusting this one. To revoke it as well, choose No and use 'Leave domain...' on the service status page.`n`nChoose a folder for the copy now?")) { return $kept }
    try {
        $target = Select-DomainKeyBackupFolder
        if (-not $target) { return $kept }
        $dir = Save-DomainKeyBackup -SourceDir $NodeData -TargetDir $target -ForbiddenRoots @($DataRoot, $InstallRoot)
    } catch { return "$kept The copy was not saved: $($_.Exception.Message)" }

    $protect = Get-DomainKeyProtectionText -Protection (Get-DomainKeyProtection -Path $keyFile)
    if (-not (Show-DdsQuestion -Title $title -Text "The copy is saved and checked:`n$dir`n`n$protect`n`nDelete the domain key from this machine and start the new domain?")) {
        return "$kept The copy is in $dir"
    }
    # The question may have been open for a while; the copy must still be there.
    if (-not (Test-DomainKeyBackup -SourceDir $NodeData -BackupDir $dir)) {
        return "$kept The copy can't be read any more: $dir"
    }
    return ''
}

# Sign this machine's revocation into the copy's folder. Returns $true only
# when the signed file is there. Otherwise it has said why on the page.
function Save-SelfRevocation {
    param([string]$PeerId)
    # A retry after a wipe that failed: the node is stopped by then, and the
    # file is already signed. Don't ask for the key a second time.
    if ($script:decomRevocationFile -and (Test-Path -LiteralPath $script:decomRevocationFile) -and
        (-not $PeerId -or $PeerId -eq $script:decomRevokedPeerId)) {
        Append-Log $el.TbDecomLog "[decom] using the revocation signed before: $script:decomRevocationFile"
        return $true
    }
    if (-not $PeerId) {
        Append-Log $el.TbDecomLog "[decom] the node did not answer, so this machine's peer id is unknown."
        Set-DecomStatus "Nothing was deleted. The revocation needs this machine's peer id, and the DdsNode service did not answer. Start it on the service status page and try again, or untick the revocation to leave without one." '#B00020'
        return $false
    }
    $keyFile = Join-Path $NodeData 'domain_key.bin'
    $out     = [IO.Path]::Combine($script:decomBackupDir, "revocation-$env:COMPUTERNAME.cbor")
    if (Test-Path -LiteralPath $out) { Remove-Item -LiteralPath $out -Force }
    Set-DecomStatus "Signing the revocation. Follow the new window."
    Append-Log $el.TbDecomLog "[decom] signing: dds-node revoke-admission --peer-id $PeerId --out $out"
    $payload = New-SelfRevocationPayload -NodeExe $NodeBin -KeyFile $keyFile -DomainFile (Join-Path $NodeData 'domain.toml') `
        -PeerId $PeerId -OutFile $out -Protection (Get-DomainKeyProtection -Path $keyFile)
    $cmd  = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($payload))
    $code = Start-DdsPowerShell -Arguments @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', $cmd)
    if ($code -ne 0 -or -not (Test-Path -LiteralPath $out -PathType Leaf)) {
        Append-Log $el.TbDecomLog "[decom] revoke-admission did not produce the file (exit $code)."
        Set-DecomStatus "Nothing was deleted. The revocation was not signed (exit $code). Try again, or untick the revocation to leave without one." '#B00020'
        return $false
    }
    $script:decomRevocationFile = $out
    $script:decomRevokedPeerId  = $PeerId
    Append-Log $el.TbDecomLog "[decom] signed. No other machine knows about it yet."
    try {
        Get-RevocationInstructions -Computer $env:COMPUTERNAME -PeerId $PeerId -File $out |
            Set-Content -LiteralPath ([IO.Path]::Combine($script:decomBackupDir, 'READ-ME-revocation.txt')) -Encoding UTF8
    } catch {
        Append-Log $el.TbDecomLog "[decom] could not save the instructions next to it: $($_.Exception.Message)"
    }
    return $true
}

function Invoke-LeaveDomain {
    if ($script:decomRunning) { return }
    $now = Get-DecomReadiness
    if ($now.Blocker) { Set-DecomStatus "Nothing was deleted. $($now.Blocker)" '#B00020'; Update-DecomButton; return }
    $keyHere = $now.KeyHere

    $el.BtnDecomRun.IsEnabled = $false
    $el.TbDecomLog.Clear()
    if (-not (Test-Path -LiteralPath $ResetScript)) {
        Append-Log $el.TbDecomLog "[decom] not found: $ResetScript"
        Set-DecomStatus "Nothing was deleted. The reset script is missing; reinstall the MSI and try again." '#B00020'
        Update-DecomButton
        return
    }

    $revoke = $keyHere -and [bool]$el.CbDecomRevoke.IsChecked
    # Best-effort record, so a crash between signing and wiping is visible.
    Write-Journal -Flow 'decommission' -State @{ status='started'; revoke=$revoke }
    $wiping = $false
    $outFile = ''
    try {
        Set-DecomLock $true
        # Keep the peer id: after a wipe that failed the node no longer
        # answers, and it is what an admin needs to revoke this machine.
        $peerId = Get-LocalPeerId
        if ($peerId) { $script:decomPeerId = $peerId } else { $peerId = $script:decomPeerId }
        if ($peerId) { Append-Log $el.TbDecomLog "[decom] peer id of this machine: $peerId" }
        if ($revoke) {
            # Only the function's own last word counts: any stray output in
            # front of a $false would make the whole result look true.
            $signedNow = Save-SelfRevocation -PeerId $peerId | Select-Object -Last 1
            if ($signedNow -ne $true) { return }
        }

        Set-DecomStatus "Wiping DDS state..."
        $outFile = [IO.Path]::GetTempFileName()

        # The signing window may have been open for minutes. Look at the copy
        # and the ticks once more, with nothing between this and the wipe.
        $now = Get-DecomReadiness
        if ($now.Blocker -or $now.KeyHere -ne $keyHere) {
            $why = if ($now.KeyHere -and -not $now.BackupOk) {
                "The copy of the domain key can't be read any more. Put the drive back or save a new copy, then try again."
            } elseif ($now.Blocker) { $now.Blocker } else { 'The domain files changed meanwhile. Try again.' }
            Append-Log $el.TbDecomLog "[decom] stopped before the wipe: $why"
            Set-DecomStatus "Nothing was deleted. $why" '#B00020'
            return
        }
        Append-Log $el.TbDecomLog "[decom] running Reset-DdsBootstrap.ps1 ..."
        $wiping  = $true
        $code = Start-DdsPowerShell -OutFile $outFile `
            -Arguments (Get-ResetArguments -Script $ResetScript -InstallDir $InstallRoot -DataDir $DataRoot -DeleteDomainKey:$keyHere)
        foreach ($line in @(Get-Content -LiteralPath $outFile)) { Append-Log $el.TbDecomLog "  $line" }

        if ($code -ne 0 -or (Test-Path -LiteralPath $NodeData)) {
            Append-Log $el.TbDecomLog "[decom] the wipe did not finish (exit $code)."
            Set-DecomStatus "The wipe did not finish (exit $code), so domain files may still be on this machine. The log below says what is left. Try again." '#B00020'
            return
        }

        Append-Log $el.TbDecomLog "[decom] DONE. This machine has left the domain. You can now uninstall DDS or join a different domain."
        if ($script:decomBackupDir) { Append-Log $el.TbDecomLog "[decom] the domain key is gone from this machine. The copy is in $script:decomBackupDir" }
        $signed = $script:decomRevocationFile
        if ($signed) {
            Append-Log $el.TbDecomLog ""
            foreach ($line in (Get-RevocationInstructions -Computer $env:COMPUTERNAME -PeerId $script:decomRevokedPeerId -File $signed)) {
                Append-Log $el.TbDecomLog $line
            }
            $readMe = [IO.Path]::Combine([IO.Path]::GetDirectoryName($signed), 'READ-ME-revocation.txt')
            $where  = if (Test-Path -LiteralPath $readMe) { "The log below and $readMe say how." } else { "The log below says how. Copy it before you close this window." }
            Set-DecomStatus "This machine has left the domain. One step is left: the other machines still trust it until you import the revocation on one of them. $where" '#9A5B00'
        } else {
            $how = " This machine's peer id is not known, because the node did not answer."
            if ($peerId) {
                $how = ' The log below shows the command.'
                Append-Log $el.TbDecomLog "[decom] to revoke this machine, run this where the domain key is, then import the file on a machine of the domain:"
                Append-Log $el.TbDecomLog "  dds-node revoke-admission --domain-key domain_key.bin --domain domain.toml --peer-id $peerId --out revocation-$env:COMPUTERNAME.cbor"
            }
            Set-DecomStatus "This machine has left the domain, but it was not revoked. If the domain has other machines, they keep trusting its peer id until its admission cert expires or an admin revokes it.$how" '#9A5B00'
        }
        # A later join in this same window gets a new identity and key.
        $script:decomBackupDir = ''; $script:decomRevocationFile = ''; $script:decomRevokedPeerId = ''; $script:decomPeerId = ''
        $el.CbDecomConfirm.IsChecked = $false
        $el.TbDecomKeyStatus.Text = ''
    } catch {
        Append-Log $el.TbDecomLog "[decom] failed: $($_.Exception.Message)"
        $what = if ($wiping) { 'The wipe may be incomplete.' } else { 'Nothing was deleted.' }
        Set-DecomStatus "$what $($_.Exception.Message)" '#B00020'
    } finally {
        if ($outFile) { Remove-Item -LiteralPath $outFile -Force -ErrorAction SilentlyContinue }
        Clear-Journal -Flow 'decommission'
        try { Enter-DecomPage } finally { Set-DecomLock $false }
    }
}

$el.BtnDecomSaveKey.add_Click({ Save-DecomKeyCopy })
$el.CbDecomDeleteKey.add_Click({ Update-DecomButton })
$el.CbDecomConfirm.add_Click({ Update-DecomButton })
$el.BtnDecomRun.add_Click({ Invoke-LeaveDomain })
$window.add_Closing({
    param($s, $e)
    if ($script:decomRunning) { $e.Cancel = $true }
})

$el.BtnUsersPolicy.add_Click({ Show-Page -Name 'PagePolicy' })
$el.BtnManage.add_Click({ Show-Page -Name 'PageManage' })
$el.BtnDecommission.add_Click({ Show-Page -Name 'PageDecommission' })
$el.BtnEnrollNewPerson.add_Click({ Start-EnrollNewPerson })
$el.BtnApproveNewPerson.add_Click({ Start-ApproveNewPerson })
$el.BtnPubAuthorize.add_Click({ Start-AuthorizeMachine })
$el.BtnPubCheck.add_Click({ Refresh-PublisherStatus })
$el.BtnPubCopyGrant.add_Click({
    if ($script:pubNodeUrn) {
        try { [Windows.Clipboard]::SetText($script:pubNodeUrn); Append-Log $el.TbPolicyLog "[authorize] machine ID copied to clipboard" }
        catch { Append-Log $el.TbPolicyLog "[authorize] The clipboard is in use. This machine's ID is: $script:pubNodeUrn" }
    }
})
$el.BtnLoadUsers.add_Click({ Load-EnrolledUsers | Out-Null; Load-Devices })
# Create (step 5) is gated on a Windows username being present, so re-evaluate
# the step buttons whenever the username field changes.
$el.TbAcctUser.add_TextChanged({ Update-AccountSteps })
$el.CbClaimSubject.add_SelectionChanged({
    $sel = $el.CbClaimSubject.SelectedItem
    if ($sel -and $sel.Tag) {
        $info = $sel.Tag
        $el.TbClaimSubject.Text = [string]$info.Urn
        # Prefill the DDS display name (safe, non-identifying). The Windows
        # username (step 1) is a login-name decision, so we do NOT guess it --
        # but we hint when it's missing so Create isn't mysteriously locked.
        if (-not ([string]$el.TbAcctFullName.Text).Trim() -and $info.Display) { $el.TbAcctFullName.Text = [string]$info.Display }
        $needUser = -not ([string]$el.TbAcctUser.Text).Trim()
        if ($info.Vouched) {
            $script:approvedUrn = [string]$info.Urn
            $el.TbApproveNpStatus.Text = if ($needUser) { "Already approved. Enter a Windows username in step 1 to create the account." } else { "Already approved -- go straight to step 5 (Create)." }
        } else {
            $el.TbApproveNpStatus.Text = "Not yet approved -- do step 4 (Approve) first."
        }
        Update-AccountSteps
    }
})
$el.BtnFillTemplate.add_Click({ Set-PolicyTemplate (Get-ComboText $el.CbTemplate) })
$el.BtnPublishJson.add_Click({
    Publish-PastedPolicy -Platform (Get-ComboText $el.CbPlatform) -Json ([string]$el.TbPolicyJson.Text)
})
$el.BtnCreateAccount.add_Click({
    $user    = ([string]$el.TbAcctUser.Text).Trim()
    $subject = ([string]$el.TbClaimSubject.Text).Trim()
    if (-not $user)    { Append-Log $el.TbPolicyLog "[account] Windows username is required"; return }
    if (-not $subject) { Append-Log $el.TbPolicyLog "[account] a DDS user (subject URN) is required — pick one or paste a URN"; return }
    if (-not (Test-DdsIdSafe $subject)) { Append-Log $el.TbPolicyLog "[account] $(Get-UnsafeIdText)"; return }
    if ($user.Length -gt 20 -or ($user -notmatch '^[A-Za-z0-9._-]+$') -or $user.EndsWith('.')) {
        Append-Log $el.TbPolicyLog "[account] invalid username: 1-20 chars, letters/digits/._- only, not ending in a dot"
        return
    }
    $full = ([string]$el.TbAcctFullName.Text).Trim()
    $groups = @()
    $rawGroups = ([string]$el.TbAcctGroups.Text).Trim()
    if ($rawGroups) { $groups = @($rawGroups -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ }) }
    # Mirror the applier's AccountEnforcer.IsValidGroupName so an invalid
    # group is caught here rather than silently failing the whole directive
    # on every endpoint.
    $badGroup = $groups | Where-Object {
        $_.Length -gt 256 -or $_.EndsWith('.') -or $_.EndsWith(' ') -or
        ($_ -match '["/\\\[\]:;|=,+*?<>@]') -or ($_ -match '[\x00-\x1f]')
    } | Select-Object -First 1
    if ($badGroup) {
        Append-Log $el.TbPolicyLog "[account] invalid group name '$badGroup' — avoid these characters: / \ [ ] : ; | = , + * ? < > @ and double-quotes; max 256 chars, no trailing dot/space"
        return
    }
    $deviceUrn = ''
    if ($el.RbAcctDevice.IsChecked) {
        if ($el.CbAcctDevice.SelectedItem) { $deviceUrn = [string]$el.CbAcctDevice.SelectedItem.Tag }
        if (-not $deviceUrn) { Append-Log $el.TbPolicyLog "[account] That computer is not known to DDS. Pick one from the list."; return }
    }
    $pwNever = [bool]$el.CbAcctPwNever.IsChecked
    Publish-ClaimAccount -User $user -Subject $subject -FullName $full -Groups $groups -DeviceUrn $deviceUrn -PwNeverExpires $pwNever
})

# ── Wizard nav buttons ────────────────────────────────────────────
$el.BtnBack.add_Click({ Pop-Page })
$el.BtnCancel.add_Click({ $window.Close() })
$el.BtnNext.add_Click({
    $el.TbIdentityWarn.Text = ''
    switch ($script:currentPage) {
        'PageNewDomain_Identity'      { Show-Page -Name 'PageNewDomain_KeyProtection' }
        'PageNewDomain_KeyProtection' { Run-Bootstrap }
        'PageNewDomain_Done'          { $window.Close() }
        'PageJoinDomain_Bundle'       { Run-JoinUnseal }
        'PageJoinDomain_Confirm'      { } # Next is disabled / replaced by automatic transition
        'PageJoinDomain_Done'         { $window.Close() }
        'PageEnrollUser_Explainer'    { Show-Page -Name 'PageEnrollUser_Password' }
        'PageEnrollUser_Password'     { Run-EnrollUser }
        'PageEnrollUser_AwaitingApproval' { $window.Close() }
        default { }
    }
})

$window.add_Closed({
    foreach ($t in @($script:bootstrapTimer, $script:adminSetupTimer, $script:saveBundleTimer, $script:joinTimer, $script:deviceEnrollTimer, $script:enrollTimer, $script:enrollPollTimer, $script:npTimer, $script:authTimer, $script:apTimer, $script:mgTimer, $healthTimer)) {
        try { if ($t) { $t.Stop() } } catch { }
    }
    # Don't orphan an in-flight FIDO2 ceremony helper (and its WebAuthn
    # prompt) if the operator closes the window mid-ceremony.
    # Setup steps that would be left half done (bootstrap, join, device
    # enrollment) run on to their end instead.
    foreach ($p in @($script:mgProc, $script:apProc, $script:npProc, $script:authProc, $script:adminSetupProc, $script:saveBundleProcess, $script:enrollProcess)) {
        try { Stop-ProcessTree $p } catch { }
    }
})

# ── Initial page ──────────────────────────────────────────────────
$initialPage = Resolve-InitialPage -Mode $Mode -State $state
$script:currentPage = $null
if ($initialPage -eq 'PageJoinDomain_Bundle') {
    $script:pageStack = @('PageWelcome')   # what "Back" leads to
    Enter-JoinDomain
}
else { Show-Page -Name $initialPage -NoStack }
# Up to 1.8.4 the console could leave the Windows password in such a file.
Get-ChildItem -Path $env:TEMP -Filter 'dds-enroll-pw-*.tmp' -File -ErrorAction SilentlyContinue |
    Remove-Item -Force -ErrorAction SilentlyContinue
$healthTimer.Start()

$window.ShowDialog() | Out-Null

using System.Windows;

namespace Yrl.Client;

public partial class PreferencesWindow : Window
{
    private readonly UiPreferenceSession _session;
    internal PreferencesWindow(UiPreferenceSession session)
    {
        _session=session;InitializeComponent();
        LanguageSystem.IsChecked=session.Saved.Language=="system";LanguageRu.IsChecked=session.Saved.Language=="ru";LanguageEn.IsChecked=session.Saved.Language=="en";
        ThemeDefault.IsChecked=session.Saved.Theme=="default";ThemeDark.IsChecked=session.Saved.Theme=="dark";ThemeLight.IsChecked=session.Saved.Theme=="light";
        if(session.LoadFailed)PreferenceStatus.Text=LocalUiText.PreferencesUnavailable;
    }
    private void Save_Click(object sender,RoutedEventArgs e)
    {
        try{
            var value=new UiPreferences(LanguageRu.IsChecked==true?"ru":LanguageEn.IsChecked==true?"en":"system",
                ThemeDark.IsChecked==true?"dark":ThemeLight.IsChecked==true?"light":"default");
            _session.Save(value);PreferenceStatus.Text=LocalUiText.PreferencesSaved;
        }catch(UiPreferenceError){PreferenceStatus.Text=LocalUiText.PreferencesSaveFailed;}
    }
    private void Close_Click(object sender,RoutedEventArgs e)=>Close();
}

using System;
using System.Linq;
using System.Globalization;
using System.Windows;

namespace Yrl.Client;

// Read/clear local nonsecret history only; this view cannot connect.
public partial class LocalHistoryWindow : Window
{
    private readonly ProfileMetadataStore _store;
    private ProfileLabelBook? _book;
    public record Row(string Time,string Name);
    public LocalHistoryWindow():this(ProfileMetadataStore.Default()){}
    internal LocalHistoryWindow(ProfileMetadataStore store)
    {
        _store=store;InitializeComponent();Title=LocalUiText.T("История подключений · YRL","Connection history · YRL");
        Notice.Text=LocalUiText.T("Последние 32 локально принятых успешных входа. Это не квитанция сервера. Адреса и реквизиты входа в истории не сохраняются.","Last 32 locally accepted successful sign-ins. Not a server receipt. No addresses or sign-in details are retained in history.");
        TimeColumn.Header=LocalUiText.T("Местное время","Local time");NameColumn.Header=LocalUiText.T("Метка профиля","Profile label");
        ClearButton.Content=LocalUiText.T("_Очистить историю","_Clear history");CloseButton.Content=LocalUiText.T("_Закрыть","_Close");
        try{_book=_store.Load();}catch(ProfileMetadataError){Status.Text=LocalUiText.T("История недоступна.","History unavailable.");}
        Refresh();
    }
    private static string ShowTime(long time){try{return DateTimeOffset.FromUnixTimeMilliseconds(time).ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss",CultureInfo.InvariantCulture);}catch(ArgumentOutOfRangeException){return LocalUiText.T("Дата недоступна","Date unavailable");}}
    private void Refresh()
    {
        var book=_book;Rows.ItemsSource=book is null?Array.Empty<Row>():book.History.Reverse().Select(e=>new Row(ShowTime(e.Time),book.HistoryName(e)??LocalUiText.T("Ручной вход или удалённый профиль","Manual or removed profile"))).ToArray();
        ClearButton.IsEnabled=_book is not null&&_book.History.Count>0;
        if(_book is not null&&_book.History.Count==0)Status.Text=LocalUiText.T("История пуста.","History is empty.");
    }
    private void Clear_Click(object sender,RoutedEventArgs e)
    {
        if(_book is null||_book.History.Count==0)return;
        if(MessageBox.Show(this,LocalUiText.T("Очистить историю? Сохранённые профили останутся.","Clear history? Saved profiles will be retained."),Title,MessageBoxButton.YesNo,MessageBoxImage.Question,MessageBoxResult.No)!=MessageBoxResult.Yes)return;
        try{var updated=_book.WithHistory(Array.Empty<ProfileHistoryEvent>());_store.Save(updated,_book);_book=updated;Refresh();}
        catch(ProfileMetadataError){Status.Text=LocalUiText.T("Не удалось подтвердить очистку. Откройте историю заново.","Clear not confirmed. Reopen history.");}
    }
    private void Close_Click(object sender,RoutedEventArgs e)=>Close();
}

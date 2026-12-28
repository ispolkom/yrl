using System;
using System.Linq;
using System.Windows;
using System.Windows.Controls;

namespace Yrl.Client;

// Explicit local saved address drafts; applying never starts a session.
public partial class LocalProfileLabelsWindow : Window
{
    private readonly ProfileMetadataStore _store;
    private readonly Func<SavedRouteDraft,string,bool>? _apply;
    private ProfileLabelBook? _book;
    private string? _selected;
    private bool _favorite;
    private bool _newMode;
    private bool _filtering;
    private bool _hiddenEdit;
    public record Row(string Id,string Name,bool Favorite,string FavoriteText);
    public LocalProfileLabelsWindow():this(ProfileMetadataStore.Default()){}
    internal LocalProfileLabelsWindow(ProfileMetadataStore store):this(store,null){}
    internal LocalProfileLabelsWindow(ProfileMetadataStore store,Func<SavedRouteDraft,string,bool>? apply)
    {
        _store=store;_apply=apply;InitializeComponent();
        Title=LocalUiText.T("Сохранённые профили · YRL","Saved profiles · YRL");
        Notice.Text=LocalUiText.T("Названия, избранное и необязательные адрес с портами. Ключи и учётные данные не сохраняются. Применение профиля не подключает к серверу.","Names, favorites and optional address and ports. No keys or credentials are stored. Applying a profile does not connect.");
        RouteExpander.Header=LocalUiText.T("Дополнительные параметры адреса","Optional address settings");RouteEnabled.Content=LocalUiText.T("Сохранить адрес и порты","Save address and ports");
        RouteHostLabel.Text=LocalUiText.T("Сервер","Host");RouteTcpLabel.Text=LocalUiText.T("TCP (обязательно)","TCP (required)");RouteUdpLabel.Text=LocalUiText.T("UDP (необязательно)","UDP (optional)");RouteSpaLabel.Text=LocalUiText.T("SPA (необязательно)","SPA (optional)");
        RouteEnabled.Checked+=(_,_)=>UpdateEditorAvailability();RouteEnabled.Unchecked+=(_,_)=>UpdateEditorAvailability();ApplyButton.Content=LocalUiText.T("_Применить адрес","_Apply address");
        NameColumn.Header=NameLabel.Text=LocalUiText.T("Название","Name");FavoriteColumn.Header=LocalUiText.T("Избранное","Favorite");
        SearchLabel.Text=LocalUiText.T("Поиск по названию","Search names");FavoritesOnly.Content=LocalUiText.T("Только избранное","Favorites only");
        LabelSearch.TextChanged+=(_,_)=>FilterChanged();
        FavoritesOnly.Checked+=(_,_)=>FilterChanged();FavoritesOnly.Unchecked+=(_,_)=>FilterChanged();
        NewButton.Content=LocalUiText.T("_Новый профиль","_New profile");SaveButton.Content=LocalUiText.T("_Сохранить","_Save");RemoveButton.Content=LocalUiText.T("_Удалить","_Remove");CloseButton.Content=LocalUiText.T("_Закрыть","_Close");
        try{_book=_store.Load();}catch(ProfileMetadataError){Result.Text=LocalUiText.T("Метаданные недоступны. Сохранение отключено.","Metadata unavailable. Saving disabled.");}
        Refresh();
    }
    private void FavoriteLabel()=>FavoriteButton.Content=_favorite?LocalUiText.T("★ В избранном","★ Favorite"):LocalUiText.T("☆ Не в избранном","☆ Not a favorite");
    private void UpdateEditorAvailability()
    {
        bool enabled=_book is not null&&!_hiddenEdit&&(_selected is not null||_newMode);
        SaveButton.IsEnabled=FavoriteButton.IsEnabled=LabelName.IsEnabled=enabled;
        RemoveButton.IsEnabled=_book is not null&&!_hiddenEdit&&_selected is not null;
        RouteEnabled.IsEnabled=enabled;RouteFields.IsEnabled=enabled&&RouteEnabled.IsChecked==true;
        ApplyButton.IsEnabled=enabled&&SelectedEntry()?.Route is not null&&_apply is not null;
    }
    private ProfileLabel? SelectedEntry()=>_book?.Entries.SingleOrDefault(e=>e.Id==_selected);
    private void SetRoute(SavedRouteDraft? route=null)
    {
        RouteEnabled.IsChecked=route is not null;RouteHost.Text=route?.Host??"";RouteTcp.Text=route?.Tcp.ToString(System.Globalization.CultureInfo.InvariantCulture)??"";
        RouteUdp.Text=route?.Udp?.ToString(System.Globalization.CultureInfo.InvariantCulture)??"";RouteSpa.Text=route?.Spa?.ToString(System.Globalization.CultureInfo.InvariantCulture)??"";
        RouteExpander.IsExpanded=route is not null;
    }
    private void FilterCaption()
    {
        int shown=Rows.Items.Count,total=_book?.Entries.Count??0;
        FilterStatus.Text=LocalUiText.T($"Показано: {shown} из {total}",$"Shown: {shown} of {total}");
        if(_hiddenEdit)FilterStatus.Text+=" · "+LocalUiText.T("Редактируемая метка скрыта фильтром. Очистите фильтр для сохранения.","Edited label is hidden by the filter. Clear it to save.");
    }
    private void FilterChanged(){if(_filtering)return;Result.Text="";RebuildRows();}
    private void RebuildRows()
    {
        _filtering=true;
        try{
            var rows=(_book?.Visible(LabelSearch.Text,FavoritesOnly.IsChecked==true)??Array.Empty<ProfileLabel>())
                .Select(e=>new Row(e.Id,e.Name,e.Favorite,e.Favorite?LocalUiText.T("Да","Yes"):LocalUiText.T("Нет","No"))).ToArray();
            Rows.ItemsSource=rows;
            var selected=rows.SingleOrDefault(r=>r.Id==_selected);Rows.SelectedItem=selected;
            _hiddenEdit=_selected is not null&&selected is null;
        }finally{_filtering=false;}
        FilterCaption();UpdateEditorAvailability();
    }
    private void Refresh(string? id=null)
    {
        _filtering=true;
        try{
            LabelSearch.Text="";FavoritesOnly.IsChecked=false;_selected=null;_hiddenEdit=false;
            _newMode=_book is not null&&!_book.Entries.Any();LabelName.Text="";_favorite=false;SetRoute();
            var item=_book?.Entries.SingleOrDefault(e=>e.Id==id);
            if(item is not null){_selected=item.Id;_newMode=false;LabelName.Text=item.Name;_favorite=item.Favorite;SetRoute(item.Route);}
            FavoriteLabel();NewButton.IsEnabled=_book is not null;
        }finally{_filtering=false;}
        RebuildRows();
    }
    private void Rows_SelectionChanged(object sender,SelectionChangedEventArgs e)
    {
        if(_filtering)return;
        _hiddenEdit=false;
        if(Rows.SelectedItem is Row row){_selected=row.Id;_newMode=false;LabelName.Text=row.Name;_favorite=row.Favorite;SetRoute(SelectedEntry()?.Route);FavoriteLabel();}
        else{if(_selected is not null){_newMode=false;LabelName.Text="";_favorite=false;SetRoute();FavoriteLabel();}_selected=null;}
        if(SaveButton is not null){FilterCaption();UpdateEditorAvailability();}
    }
    private void Favorite_Click(object sender,RoutedEventArgs e){_favorite=!_favorite;FavoriteLabel();}
    private void New_Click(object sender,RoutedEventArgs e){Rows.SelectedItem=null;_selected=null;_newMode=true;_hiddenEdit=false;LabelName.Text="";_favorite=false;SetRoute();FavoriteLabel();RebuildRows();Result.Text="";LabelName.Focus();}
    private void Publish(ProfileLabelBook updated,string? selected=null)
    {
        if(_book is null)return;
        try{_store.Save(updated,_book);_book=updated;Refresh(selected);Result.Text=LocalUiText.T("Сохранено.","Saved.");}
        catch(ProfileMetadataError){Result.Text=LocalUiText.T("Не удалось подтвердить сохранение. Закройте и откройте список для сверки.","Save not confirmed. Close and reopen the list to check.");}
    }
    private void Save_Click(object sender,RoutedEventArgs e)
    {
        if(_book is null||_hiddenEdit||(_selected is null&&!_newMode))return;
        SavedRouteDraft? route;
        try{route=RouteEnabled.IsChecked==true?SavedRouteDraft.Parse(RouteHost.Text,RouteTcp.Text,RouteUdp.Text,RouteSpa.Text):null;}
        catch(ProfileMetadataError){Result.Text=LocalUiText.T("Проверьте адрес и порты.","Check address and ports.");return;}
        try{
            var old=SelectedEntry();string? id=_selected;
            if(old is null||old.Route!=route){var used=_book.Entries.Select(x=>x.Id).Concat(_book.History.Select(x=>x.ProfileId)).ToHashSet();do{id=Guid.NewGuid().ToString("N");}while(used.Contains(id));}
            var item=new ProfileLabel(id!,LabelName.Text.Trim(),_favorite,route);
            var items=_book.Entries.Select(x=>x.Id==_selected?item:x);if(_selected is null)items=items.Append(item);
            Publish(_book.WithEntries(items),id);
        }catch(ProfileMetadataError){Result.Text=LocalUiText.T("Название должно содержать 1–64 видимых символа; максимум 32 метки.","Use 1–64 visible characters; maximum 32 labels.");}
    }
    private bool CurrentBook()
    {
        try{if(_book is not null&&_store.Load().Same(_book))return true;}catch(ProfileMetadataError){}
        Result.Text=LocalUiText.T("Профиль изменён. Откройте список заново.","Profile changed. Reopen the list.");return false;
    }
    private void Apply_Click(object sender,RoutedEventArgs e)
    {
        var item=SelectedEntry();var route=item?.Route;if(_hiddenEdit||route is null||item is null||_apply is null||!CurrentBook())return;
        if(MessageBox.Show(this,LocalUiText.T("Применить сохранённый адрес? Текущие ключи и данные входа будут очищены. Подключение не выполняется.","Apply the saved address? Current keys and sign-in fields will be cleared. No connection is made."),Title,MessageBoxButton.YesNo,MessageBoxImage.Question,MessageBoxResult.No)!=MessageBoxResult.Yes)return;
        if(!CurrentBook())return;
        if(_apply(route,item.Id))Close();else Result.Text=LocalUiText.T("Сначала завершите текущий сеанс.","End the current session first.");
    }
    private void Remove_Click(object sender,RoutedEventArgs e)
    {
        if(_book is null||_hiddenEdit||_selected is null)return;
        if(MessageBox.Show(this,LocalUiText.T("Удалить выбранный профиль и его сохранённый адрес?","Remove selected profile and its saved address?"),Title,MessageBoxButton.YesNo,MessageBoxImage.Question,MessageBoxResult.No)==MessageBoxResult.Yes)
            Publish(_book.WithEntries(_book.Entries.Where(x=>x.Id!=_selected)));
    }
    private void Close_Click(object sender,RoutedEventArgs e)=>Close();
}

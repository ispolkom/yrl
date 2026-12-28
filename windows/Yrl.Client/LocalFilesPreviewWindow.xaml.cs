using System;
using System.IO;
using System.Linq;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using Microsoft.Win32;

namespace Yrl.Client;

// Explicit offline selection and local destination browser. No session or Native.
public partial class LocalFilesPreviewWindow : Window
{
    private sealed record Choice(string RawPath, LocalFileLabel Label, LocalCatalogMetadata Metadata)
    {
        public string Name => Label.Name;
        public string FullPath => Label.FullPath;
        public string Size => LocalCatalogMetadata.SizeLabel(Metadata.Size, LocalUiText.T("ru","en")=="en");
        public string Modified => Metadata.ModifiedLabel;
        public string ExactSize => Metadata.Size?.ToString(System.Globalization.CultureInfo.InvariantCulture)??"—";
    }
    private Choice[] _rows = Array.Empty<Choice>();
    private Choice[] _destinationRows = Array.Empty<Choice>();
    private string? _sourceSort, _destinationSort;
    private bool _sourceDescending, _destinationDescending;
    private string? _destination, _destinationRoot, _sourceFolder, _sourceRoot;
    private bool _showDestinationPane;
    private const double MinimumTwoPaneWidth =720;
    private const double ShortLayoutHeight =420;
    private void RefreshResponsivePanes()
    {
        if(FileLayout.ActualWidth<=0)return;
        bool compact=FileLayout.ActualWidth<MinimumTwoPaneWidth;
        PaneSelector.Visibility=compact?Visibility.Visible:Visibility.Collapsed;
        Grid.SetColumn(LocalSourcePane,0);Grid.SetColumnSpan(LocalSourcePane,compact?3:1);
        Grid.SetColumn(LocalDestinationPane,compact?0:2);Grid.SetColumnSpan(LocalDestinationPane,compact?3:1);
        LocalSourcePane.Visibility=!compact||!_showDestinationPane?Visibility.Visible:Visibility.Collapsed;
        LocalDestinationPane.Visibility=!compact||_showDestinationPane?Visibility.Visible:Visibility.Collapsed;
        ShowSourceButton.IsEnabled=_showDestinationPane;ShowDestinationButton.IsEnabled=!_showDestinationPane;
    }
    private void RefreshShortLayout()
    {
        // Use the entire logical content height, including the margin, to avoid oscillation.
        bool shortLayout=LocalLayoutRoot.ActualHeight+LocalLayoutRoot.Margin.Top+LocalLayoutRoot.Margin.Bottom<ShortLayoutHeight;
        LocalLayoutRoot.Margin=new Thickness(shortLayout?5:18);
        LocalHeader.Margin=new Thickness(0,0,0,shortLayout?2:10);
        LocalLogo.Width=LocalLogo.Height=shortLayout?28:44;
        LocalLogoImage.Width=LocalLogoImage.Height=shortLayout?24:36;
        LocalBrand.FontSize=shortLayout?15:20;
        LocalOfflineNotice.FontSize=shortLayout?10:12;
        PaneSelector.Margin=new Thickness(0,0,0,shortLayout?2:8);
        LocalSearchRow.Margin=DestinationPath.Margin=new Thickness(0,shortLayout?1:8,0,shortLayout?1:8);
        SourceFolderPath.Margin=new Thickness(0,shortLayout?1:4,0,shortLayout?1:4);
        // A visible horizontal scrollbar consumes a complete row at 150% in a short window.
        // Hidden retains keyboard scrolling, text selection and the full-path tooltip.
        var pathScrollbar=shortLayout?ScrollBarVisibility.Hidden:ScrollBarVisibility.Auto;
        ScrollViewer.SetHorizontalScrollBarVisibility(SourceFolderPath,pathScrollbar);
        ScrollViewer.SetHorizontalScrollBarVisibility(DestinationPath,pathScrollbar);
        LocalFooter.Margin=new Thickness(0,shortLayout?2:8,0,0);
        StatusText.Margin=new Thickness(0,shortLayout?2:6,0,shortLayout?2:6);
        // Full selected paths stay available through the existing list row tooltips and accessibility names.
        SourcePathDetails.Visibility=shortLayout?Visibility.Collapsed:Visibility.Visible;
        DestinationPathDetails.Visibility=shortLayout?Visibility.Collapsed:Visibility.Visible;
    }
    private void ShowSource_Click(object sender,RoutedEventArgs e){_showDestinationPane=false;RefreshResponsivePanes();}
    private void ShowDestination_Click(object sender,RoutedEventArgs e){_showDestinationPane=true;RefreshResponsivePanes();}

    public LocalFilesPreviewWindow()
    {
        InitializeComponent();
        Loaded+=(_,_)=>{RefreshShortLayout();RefreshResponsivePanes();};
        LocalLayoutRoot.SizeChanged+=(_,e)=>{if(e.HeightChanged)RefreshShortLayout();};
        FileLayout.SizeChanged+=(_,e)=>{if(e.WidthChanged)RefreshResponsivePanes();};
        SearchName.TextChanged += (_, _) => ApplySearch();
        Loaded += (_,_)=>{FitColumns(LocalFiles);FitColumns(DestinationFiles);};
        LocalFiles.SizeChanged += (_,e)=>{if(e.WidthChanged)FitColumns(LocalFiles);};
        DestinationFiles.SizeChanged += (_,e)=>{if(e.WidthChanged)FitColumns(DestinationFiles);};
        ConfigureLocalActions();
    }
    // Only focused local list actions; no automatic copy or changes to file contents.
    private void ConfigureLocalActions()
    {
        var sourceMenu = new ContextMenu();
        sourceMenu.SetResourceReference(StyleProperty, "NodeLocalContextStyle");
        var selectAll = new MenuItem { Header = LocalUiText.SelectVisible, InputGestureText = "Ctrl+A" };
        var selectEligible = new MenuItem { Header = LocalUiText.SelectEligible, InputGestureText = "Ctrl+Shift+A" };
        var clearSelection = new MenuItem { Header = LocalUiText.ClearVisible, InputGestureText = "Esc" };
        var find = new MenuItem { Header = LocalUiText.FindVisible, InputGestureText = "Ctrl+F" };
        selectAll.Click += (_,_) => RunSourceAction("all");
        selectEligible.Click += (_,_) => RunSourceAction("eligible");
        clearSelection.Click += (_,_) => RunSourceAction("none");
        find.Click += (_,_) => RunSourceAction("find");
        sourceMenu.Items.Add(selectAll); sourceMenu.Items.Add(clearSelection); sourceMenu.Items.Add(find); sourceMenu.Items.Add(selectEligible);
        var sourceOpen=new MenuItem{Header=LocalUiText.OpenLocalFolder,InputGestureText="Enter"};
        var sourceUp=new MenuItem{Header=LocalUiText.ParentLocalFolder,InputGestureText="Alt+↑"};
        var sourceRefresh=new MenuItem{Header=LocalUiText.RefreshSourceFolder,InputGestureText="F5"};
        sourceOpen.Click+=(_,_)=>OpenSelectedSourceFolder();
        sourceUp.Click+=(_,_)=>OpenParentSourceFolder();
        sourceRefresh.Click+=(_,_)=>RefreshSourceFolder();
        foreach(var item in new[]{sourceOpen,sourceUp,sourceRefresh})sourceMenu.Items.Add(item);
        foreach(var item in new[]{selectAll,clearSelection,find,selectEligible,sourceOpen,sourceUp,sourceRefresh}) item.SetResourceReference(StyleProperty, "NodeLocalMenuItemStyle");
        void UpdateSourceMenu() {
            selectAll.IsEnabled = LocalFiles.Items.Count > 0;
            clearSelection.IsEnabled = LocalFiles.SelectedItems.Count > 0;
            find.IsEnabled = SearchName.IsEnabled;
            selectEligible.IsEnabled = EligibleVisibleSources().Length>0;
            sourceOpen.IsEnabled=_sourceFolder is not null&&LocalFiles.SelectedItems.Count==1&&LocalFiles.SelectedItem is Choice choice&&choice.Metadata.Directory;
            sourceUp.IsEnabled=_sourceFolder is not null&&_sourceRoot is not null&&!StringComparer.OrdinalIgnoreCase.Equals(_sourceFolder,_sourceRoot);
            sourceRefresh.IsEnabled=_sourceFolder is not null;
        }
        sourceMenu.Opened += (_,_) => UpdateSourceMenu();
        LocalFiles.SelectionChanged += (_,_) => UpdateSourceMenu();
        AddEntryActions(sourceMenu,LocalFiles,true);
        LocalFiles.ContextMenu = sourceMenu;
        LocalFiles.MouseDoubleClick+=(_,e)=>{
            if(e.ChangedButton==MouseButton.Left&&e.OriginalSource is DependencyObject origin&&
               ItemsControl.ContainerFromElement(LocalFiles,origin) is ListViewItem&&OpenSelectedSourceFolder())e.Handled=true;
        };
        LocalFiles.PreviewKeyDown += (_,e) => {
            var mods=Keyboard.Modifiers;
            var action = mods == ModifierKeys.Control && e.Key == Key.A ? "all" :
                mods == (ModifierKeys.Control | ModifierKeys.Shift) && e.Key == Key.A ? "eligible" :
                mods == ModifierKeys.Control && e.Key == Key.F ? "find" :
                mods == ModifierKeys.None && e.Key == Key.Escape ? "none" : null;
            if(action is not null && RunSourceAction(action)) e.Handled=true;
            else if(e.Key==Key.Enter&&mods==ModifierKeys.None&&OpenSelectedSourceFolder())e.Handled=true;
            else if(e.SystemKey==Key.Up&&mods==ModifierKeys.Alt&&OpenParentSourceFolder())e.Handled=true;
            else if(e.Key==Key.F5&&mods==ModifierKeys.None&&RefreshSourceFolder())e.Handled=true;
        };
        var destinationMenu = new ContextMenu();
        destinationMenu.SetResourceReference(StyleProperty, "NodeLocalContextStyle");
        var refresh = new MenuItem { Header = LocalUiText.RefreshDestination, InputGestureText = "F5" };
        refresh.SetResourceReference(StyleProperty, "NodeLocalMenuItemStyle");
        refresh.Click += (_,e) => { if(RefreshButton.IsEnabled) Refresh_Click(refresh,e); };
        var newFolder = new MenuItem { Header=LocalUiText.NewLocalFolder, InputGestureText="Ctrl+Shift+N", IsEnabled=false };
        newFolder.SetResourceReference(StyleProperty,"NodeLocalMenuItemStyle");
        newFolder.Click += (_,_) => OpenDestinationPicker(true);
        var openFolder=new MenuItem{Header=LocalUiText.OpenLocalFolder,InputGestureText="Enter"};
        var parentFolder=new MenuItem{Header=LocalUiText.ParentLocalFolder,InputGestureText="Alt+↑"};
        foreach(var item in new[]{openFolder,parentFolder})item.SetResourceReference(StyleProperty,"NodeLocalMenuItemStyle");
        openFolder.Click+=(_,_)=>OpenSelectedDestination();
        parentFolder.Click+=(_,_)=>OpenParentDestination();
        destinationMenu.Items.Add(refresh);
        destinationMenu.Items.Add(openFolder);
        destinationMenu.Items.Add(parentFolder);
        destinationMenu.Items.Add(newFolder);
        destinationMenu.Opened += (_,_) => {
            refresh.IsEnabled=RefreshButton.IsEnabled;newFolder.IsEnabled=_destination is not null;
            openFolder.IsEnabled=_destination is not null&&DestinationFiles.SelectedItem is Choice choice&&choice.Metadata.Directory;
            parentFolder.IsEnabled=_destination is not null&&_destinationRoot is not null&&!StringComparer.OrdinalIgnoreCase.Equals(_destination,_destinationRoot);
        };
        DestinationFiles.ContextMenu=destinationMenu;
        AddEntryActions(destinationMenu,DestinationFiles,false);
        DestinationFiles.MouseDoubleClick+=(_,e)=>{
            if(e.ChangedButton==MouseButton.Left&&e.OriginalSource is DependencyObject origin&&
               ItemsControl.ContainerFromElement(DestinationFiles,origin) is ListViewItem&&OpenSelectedDestination())e.Handled=true;
        };
        DestinationFiles.PreviewKeyDown += (_,e) => {
            if(e.Key==Key.F5 && Keyboard.Modifiers==ModifierKeys.None && RefreshButton.IsEnabled) {
                Refresh_Click(RefreshButton,e); e.Handled=true;
            } else if(e.Key==Key.N && Keyboard.Modifiers==(ModifierKeys.Control|ModifierKeys.Shift) && _destination is not null) {
                OpenDestinationPicker(true);e.Handled=true;
            } else if(e.Key==Key.Enter && Keyboard.Modifiers==ModifierKeys.None && OpenSelectedDestination())e.Handled=true;
            else if(e.SystemKey==Key.Up && Keyboard.Modifiers==ModifierKeys.Alt && OpenParentDestination())e.Handled=true;
        };
    }

    private void AddEntryActions(ContextMenu menu,ListView list,bool source)
    {
        var properties=LocalUiText.T("Свойства","Properties");
        var rename=LocalUiText.T("Переименовать…","Rename…");
        var move=LocalUiText.T("Переместить в назначение…","Move to destination…");
        var delete=LocalUiText.T("Удалить…","Delete…");
        void Action(string title,string? operation)
        {
            var item=new MenuItem{Header=title};
            item.SetResourceReference(StyleProperty,"NodeLocalMenuItemStyle");
            menu.Items.Add(item);
            menu.Opened+=(_,_)=>item.IsEnabled=list.SelectedItems.Count==1&&list.SelectedItem is Choice choice&&
                (operation is null||choice.Metadata.Stamp is not null)&&(operation!="move"||_destination is not null);
            item.Click+=(_,_)=>{
                if(list.SelectedItems.Count!=1||list.SelectedItem is not Choice choice)return;
                if(operation is null)
                {
                    MessageBox.Show(this,$"{choice.FullPath}\n{choice.Size}\n{choice.Modified}",properties,MessageBoxButton.OK);
                    return;
                }
                string? folder=operation=="move"?_destination:Path.GetDirectoryName(choice.RawPath);
                string? name=null;
                if(operation=="rename")
                {
                    name=ReadEntryName(rename,Path.GetFileName(choice.RawPath));
                    if(name is null)return;
                }
                else
                {
                    string message=operation=="delete"
                        ?LocalUiText.T($"Удалить без корзины? Папка должна быть пустой.\n{choice.FullPath}",$"Permanently delete? A folder must be empty.\n{choice.FullPath}")
                        :$"{choice.FullPath}\n→ {LocalFileSelection.DisplayPath(folder??string.Empty)}";
                    if(MessageBox.Show(this,message,title,MessageBoxButton.OKCancel,MessageBoxImage.Question,MessageBoxResult.Cancel)!=MessageBoxResult.OK)return;
                }
                if(operation!="delete"&&folder is null)return;
                var result=LocalCopyQueue.EditEntry(choice.Metadata,operation=="delete"?null:folder,name);
                if(result==LocalCopyState.Saved)
                {
                    if(_sourceFolder is not null)RefreshSourceFolder();
                    else if(source)SetSources(_rows.Where(row=>row!=choice).Select(row=>row.RawPath).ToArray());
                    if(_destination is not null)Refresh_Click(RefreshButton,new RoutedEventArgs());
                }
                StatusText.Text=result switch{
                    LocalCopyState.Saved=>LocalUiText.T("Операция завершена.","Operation complete."),
                    LocalCopyState.Exists=>LocalUiText.T("Имя уже занято.","Name already exists."),
                    _=>LocalUiText.T("Операция отклонена. Проверьте выбор, права и файловую систему.","Operation refused. Check selection, permissions and filesystem.")
                };
            };
        }
        menu.Items.Add(new Separator());
        Action(properties,null);
        Action(rename,"rename");
        if(source)Action(move,"move");
        Action(delete,"delete");
    }

    private string? ReadEntryName(string title,string initial)
    {
        var input=new TextBox{Text=initial,MaxLength=255,Margin=new Thickness(10)};
        var confirm=new Button{Content=LocalUiText.T("Применить","Apply"),IsDefault=true,Margin=new Thickness(10)};
        var cancel=new Button{Content=LocalUiText.T("Отмена","Cancel"),IsCancel=true,Margin=new Thickness(10)};
        var buttons=new StackPanel{Orientation=Orientation.Horizontal};buttons.Children.Add(confirm);buttons.Children.Add(cancel);
        var body=new StackPanel();body.Children.Add(input);body.Children.Add(buttons);
        var dialog=new Window{Owner=this,Title=title,Content=body,Width=420,SizeToContent=SizeToContent.Height,
            ResizeMode=ResizeMode.NoResize,WindowStartupLocation=WindowStartupLocation.CenterOwner,ShowInTaskbar=false};
        dialog.SetResourceReference(StyleProperty,"NodeWindowStyle");
        confirm.Click+=(_,_)=>dialog.DialogResult=true;
        dialog.Loaded+=(_,_)=>{input.Focus();input.SelectAll();};
        return dialog.ShowDialog()==true?input.Text:null;
    }
    private Choice[] EligibleVisibleSources() => LocalFiles.Items.Cast<Choice>().Where(row=>LocalCopyQueue.IsEligibleSource(row.Metadata)).ToArray();
    private bool RunSourceAction(string action)
    {
        switch(action) {
            case "all" when LocalFiles.Items.Count > 0: LocalFiles.SelectAll(); return true;
            case "eligible":
                var eligible=EligibleVisibleSources();
                if(eligible.Length==0)return false;
                if(!LocalCopyQueue.SelectionFits(eligible.Select(row=>row.Metadata).ToArray())){
                    StatusText.Text=LocalUiText.T("Превышен лимит 32 файлов или 2 ГиБ. Уточните поиск; выбор не изменён.","Limit of 32 files or 2 GiB exceeded. Refine search; selection unchanged.");return true;
                }
                LocalFiles.UnselectAll();foreach(var row in eligible)LocalFiles.SelectedItems.Add(row);
                StatusText.Text=LocalUiText.T($"Выбрано подходящих файлов: {eligible.Length}. Копирование не начато.",$"Eligible files selected: {eligible.Length}. Copy not started.");return true;
            case "none" when LocalFiles.Items.Count > 0: LocalFiles.UnselectAll(); return true;
            case "find" when SearchName.IsEnabled: SearchName.Focus(); return true;
            default: return false;
        }
    }

    private static Choice[] Choices(string[] raw, bool source = false) => raw.Distinct(StringComparer.Ordinal)
        .Select(p => new Choice(p, LocalFileSelection.Describe(new[] { p }).Single(), LocalCopyQueue.DescribeMetadata(p, source))).ToArray();
    private void ApplySearch()
    {
        var visible = LocalFileSelection.FilterDisplayNames(_rows.Select(r => r.Label), SearchName.Text).ToHashSet();
        LocalFiles.SelectedIndex = -1;
        LocalFiles.ItemsSource = Sorted(_rows.Where(r => visible.Contains(r.Label)).ToArray(), _sourceSort, _sourceDescending);
        LocalFiles.SelectedIndex = -1;
        SearchCount.Text = LocalUiText.T($"{visible.Count} из {_rows.Length}",$"{visible.Count} of {_rows.Length}");
        UpdateCopy();
    }
    private static void FitColumns(ListView pane)
    {
        if(pane.View is GridView view && view.Columns.Count==3)
            view.Columns[0].Width=LocalFileSelection.FitNameColumn(pane.ActualWidth,view.Columns[1].Width,view.Columns[2].Width,SystemParameters.VerticalScrollBarWidth+8);
    }
    private static void SortIndicator(ListView pane,string field,bool descending,bool source)
    {
        if(pane.View is not GridView view)return;
        foreach(var col in view.Columns)if(col.Header is GridViewColumnHeader h && h.Tag is string name)
        {
            string label=name switch{"name"=>source?LocalUiText.Source:LocalUiText.Destination,"size"=>LocalUiText.CatalogSize,"modified"=>LocalUiText.CatalogModified,_=>name};
            h.Content=label+(name==field?(descending?" ↓":" ↑"):"");
            h.ToolTip=name==field?LocalUiText.T(descending?"По убыванию":"По возрастанию",descending?"Descending":"Ascending"):label;
        }
    }
    private static Choice[] Sorted(Choice[] rows,string? field,bool descending)
    {
        if(field is null)return rows;
        var map=rows.ToDictionary(row=>row.RawPath,StringComparer.Ordinal);
        return LocalCatalogMetadata.Order(rows.Select(row=>row.Metadata),field,descending).Select(m=>map[m.RawPath]).ToArray();
    }
    private void SourceSort_Click(object sender,RoutedEventArgs e)
    {
        if(sender is not GridViewColumnHeader h || h.Tag is not string field)return;
        _sourceDescending=_sourceSort==field&&!_sourceDescending;_sourceSort=field;SortIndicator(LocalFiles,field,_sourceDescending,true);ApplySearch();
    }
    private void DestinationSort_Click(object sender,RoutedEventArgs e)
    {
        if(sender is not GridViewColumnHeader h || h.Tag is not string field)return;
        _destinationDescending=_destinationSort==field&&!_destinationDescending;_destinationSort=field;SortIndicator(DestinationFiles,field,_destinationDescending,false);
        DestinationFiles.SelectedIndex=-1;DestinationFiles.ItemsSource=Sorted(_destinationRows,_destinationSort,_destinationDescending);
    }
    private void UpdateCopy()
    {
        if(LocalFiles is null)return;
        var block=LocalCopyQueue.SelectionBlock(LocalFiles.SelectedItems.Cast<Choice>().Select(row=>row.Metadata).ToArray());
        if (CopyButton is not null) CopyButton.IsEnabled = _destination is not null && block==LocalSelectionBlock.None;
        if(SelectionHint is null)return;
        string hint=block switch{
            LocalSelectionBlock.CountLimit=>LocalUiText.T("Можно выбрать не более 32 файлов.","Select no more than 32 files."),
            LocalSelectionBlock.Ineligible=>LocalUiText.T("Выберите доступные файлы до 512 МиБ каждый.","Select available files up to 512 MiB each."),
            LocalSelectionBlock.TotalLimit=>LocalUiText.T("Выбранные файлы превышают общий предел 2 ГиБ.","Selected files exceed the 2 GiB total limit."),
            _=>""
        };
        SelectionHint.Text=hint;
        SelectionHint.Visibility=hint.Length==0?Visibility.Collapsed:Visibility.Visible;
    }
    private void Selection_Changed(object sender, SelectionChangedEventArgs e) => UpdateCopy();
    private void Choose_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            var dialog = new OpenFileDialog { Title = LocalUiText.T("Выбрать локальные файлы","Choose local files"), Multiselect = true, CheckFileExists = true, ValidateNames = true, DereferenceLinks = false };
            if (dialog.ShowDialog(this) != true) return;
            if (LocalFileSelection.DescribeBounded(dialog.FileNames) is null) { StatusText.Text = LocalUiText.T("Недопустимое число файлов. Предыдущий выбор сохранён.","Invalid file count. Previous selection retained."); return; }
            SetSources(dialog.FileNames);
        }
        catch (Exception) { StatusText.Text = LocalUiText.T("Не удалось обновить локальный выбор.","Could not update local selection."); }
    }
    internal void SetSources(string[] raw)
    {
        var selected=Choices(raw, source:true);
        _sourceRoot=_sourceFolder=null;SourceFolderPath.Text="";SourceFolderPath.Visibility=Visibility.Collapsed;
        _rows = selected; SearchName.Text = ""; SearchName.IsEnabled = true; ApplySearch();
        LocalFiles.SelectedIndex = 0; ClearButton.IsEnabled = true;
        StatusText.Text = LocalUiText.T($"Выбрано файлов: {_rows.Length}. Отметьте до {LocalCopyQueue.Limit} источников и выберите назначение.",$"Chosen: {_rows.Length}. Select up to {LocalCopyQueue.Limit} sources and a destination.");
    }
    private void Clear_Click(object sender, RoutedEventArgs e)
    {
        _sourceRoot=_sourceFolder=null;SourceFolderPath.Text="";SourceFolderPath.Visibility=Visibility.Collapsed;
        _rows = Array.Empty<Choice>(); SearchName.Text = ""; SearchName.IsEnabled = false; ApplySearch(); ClearButton.IsEnabled = false;
        StatusText.Text = LocalUiText.T("Источники очищены. Файлы не изменены.","Sources cleared. Files unchanged.");
    }
    internal OpenFolderDialog BuildSourceFolderPicker()
    {
        var picker=new OpenFolderDialog{Title=LocalUiText.ChooseSourceFolderAccess,Multiselect=false};
        if(_sourceFolder is not null&&_sourceRoot is not null)
        {
            // A stale previous folder must not prevent a new explicit choice.
            string? initial=LocalCopyQueue.DestinationWithinRoot(_sourceRoot,_sourceFolder);
            if(initial is not null)picker.InitialDirectory=initial;
        }
        return picker;
    }
    private void ChooseSourceFolder_Click(object sender,RoutedEventArgs e)
    {
        try
        {
            var picker=BuildSourceFolderPicker();
            if(picker.ShowDialog(this)==true)SetSourceFolder(picker.FolderName);
        }
        catch(Exception){StatusText.Text=LocalUiText.T("Папка недоступна. Предыдущий выбор сохранён.","Folder unavailable. Previous selection retained.");}
    }
    internal void SetSourceFolder(string raw)=>ApplySourceFolder(raw,true);
    private void ApplySourceFolder(string raw,bool replaceRoot)
    {
        if(!replaceRoot)
        {
            if(_sourceRoot is null)throw new IOException("local source root required");
            raw=LocalCopyQueue.DestinationWithinRoot(_sourceRoot,raw)??throw new IOException("local source unavailable");
        }
        var result=LocalCopyQueue.DescribeSourceFolder(raw);
        var rows=result.Entries.Select(m=>new Choice(m.RawPath,LocalFileSelection.Describe(new[]{m.RawPath}).Single(),m)).ToArray();
        string folder=Path.TrimEndingDirectorySeparator(result.Folder);
        if(replaceRoot)_sourceRoot=folder;
        _sourceFolder=folder;SourceFolderPath.Text=LocalFileSelection.DisplayPath(folder);SourceFolderPath.Visibility=Visibility.Visible;
        _rows=rows;SearchName.Text="";SearchName.IsEnabled=true;ApplySearch();ClearButton.IsEnabled=true;
        StatusText.Text=result.Truncated?LocalUiText.T("Показаны первые 256 имён. Выберите источники; копирование не начато.","First 256 names shown. Select sources; copy not started."):LocalUiText.T("Локальная папка источника открыта. Выберите файлы; копирование не начато.","Local source folder opened. Select files; copy not started.");
    }
    private bool OpenSelectedSourceFolder()
    {
        if(_sourceRoot is null||_sourceFolder is null||LocalFiles.SelectedItems.Count!=1||LocalFiles.SelectedItem is not Choice row||!row.Metadata.Directory)return false;
        return NavigateSourceFolder(LocalCopyQueue.DestinationChild(_sourceRoot,_sourceFolder,row.RawPath));
    }
    private bool OpenParentSourceFolder()
    {
        if(_sourceRoot is null||_sourceFolder is null||StringComparer.OrdinalIgnoreCase.Equals(_sourceRoot,_sourceFolder))return false;
        return NavigateSourceFolder(LocalCopyQueue.DestinationParent(_sourceRoot,_sourceFolder));
    }
    private bool RefreshSourceFolder()=>_sourceFolder is not null&&NavigateSourceFolder(_sourceFolder);
    private bool NavigateSourceFolder(string? path)
    {
        try
        {
            if(path is null)throw new IOException("local source unavailable");
            ApplySourceFolder(path,false);
        }
        catch(Exception){StatusText.Text=LocalUiText.T("Папка недоступна. Предыдущий выбор сохранён.","Folder unavailable. Previous selection retained.");}
        return true;
    }
    private void Destination_Click(object sender, RoutedEventArgs e) => OpenDestinationPicker(false);
    // Windows owns the explicit folder-creation interaction in this standard
    // chooser. The app does not create names or infer that a folder was created.
    internal OpenFolderDialog BuildDestinationPicker(bool newFolder)
    {
        var picker=new OpenFolderDialog { Title=newFolder?LocalUiText.NewLocalFolderTitle:LocalUiText.T("Выберите локальную папку назначения","Choose local destination folder"), Multiselect=false };
        if (newFolder)
        {
            if (_destination is null) throw new IOException("local destination required");
            picker.InitialDirectory=LocalCopyQueue.DescribeDestination(_destination).Folder;
        }
        return picker;
    }
    private void OpenDestinationPicker(bool newFolder)
    {
        try
        {
            if(newFolder && _destination is null)return;
            var picker=BuildDestinationPicker(newFolder);
            if(picker.ShowDialog(this)==true)SetDestination(picker.FolderName);
        }
        catch(Exception) { StatusText.Text=LocalUiText.T("Локальная папка недоступна. Предыдущий выбор сохранён.","Local folder unavailable. Previous selection retained."); }
    }
    internal void SetDestination(string raw) => ApplyDestination(raw,true);
    private void ApplyDestination(string raw,bool replaceRoot)
    {
        if(!replaceRoot)
        {
            if(_destinationRoot is null)throw new IOException("local destination root required");
            raw=LocalCopyQueue.DestinationWithinRoot(_destinationRoot,raw)??throw new IOException("local destination unavailable");
        }
        var result=LocalCopyQueue.DescribeDestination(raw);
        var rows=Choices(result.Entries,source:true);
        string folder=Path.TrimEndingDirectorySeparator(result.Folder);
        if(replaceRoot)_destinationRoot=folder;
        _destination=folder;DestinationPath.Text=LocalFileSelection.DisplayPath(folder);
        _destinationRows=rows;DestinationFiles.SelectedIndex=-1;DestinationFiles.ItemsSource=Sorted(_destinationRows,_destinationSort,_destinationDescending);RefreshButton.IsEnabled=true;
        StatusText.Text=result.Truncated?LocalUiText.T("Показаны первые 256 имён назначения. Существующие имена не заменяются.","First 256 destination names shown. Existing names are not replaced."):LocalUiText.T("Назначение выбрано. Существующие имена не заменяются.","Destination selected. Existing names are not replaced.");
        UpdateCopy();
    }
    private bool OpenSelectedDestination()
    {
        if(_destinationRoot is null||_destination is null||DestinationFiles.SelectedItem is not Choice row||!row.Metadata.Directory)return false;
        string? child=LocalCopyQueue.DestinationChild(_destinationRoot,_destination,row.RawPath);
        return NavigateDestination(child);
    }
    private bool OpenParentDestination()
    {
        if(_destinationRoot is null||_destination is null||StringComparer.OrdinalIgnoreCase.Equals(_destinationRoot,_destination))return false;
        return NavigateDestination(LocalCopyQueue.DestinationParent(_destinationRoot,_destination));
    }
    private bool NavigateDestination(string? path)
    {
        try
        {
            if(path is null)throw new IOException("local destination unavailable");
            ApplyDestination(path,false);
        }
        catch(Exception) {StatusText.Text=LocalUiText.T("Папка недоступна. Предыдущий выбор сохранён.","Folder unavailable. Previous selection retained.");}
        return true;
    }
    private void Refresh_Click(object sender, RoutedEventArgs e)
    {try{if(_destination is not null)ApplyDestination(_destination,false);}catch(Exception){StatusText.Text=LocalUiText.T("Не удалось обновить назначение.","Could not refresh destination.");}}
    internal LocalCopyItem[] PlanSelected() => LocalCopyQueue.Plan(LocalFiles.SelectedItems.Cast<Choice>().Select(r => r.Metadata).ToArray(), _destination ?? throw new IOException("destination required"));
    private void Copy_Click(object sender, RoutedEventArgs e)
    {
        try { var items=PlanSelected(); new LocalCopyQueueWindow(items) { Owner=this }.ShowDialog(); Refresh_Click(sender,e); }
        catch (Exception) { StatusText.Text = LocalUiText.T("Выбор изменился или локальное назначение недоступно; копирование не начато. Выберите файлы заново.","Selection changed or local destination unavailable; copy did not start. Select files again."); }
    }
    private void Compare_Click(object sender, RoutedEventArgs e) => new LocalDigestComparisonWindow { Owner = this }.ShowDialog();
}

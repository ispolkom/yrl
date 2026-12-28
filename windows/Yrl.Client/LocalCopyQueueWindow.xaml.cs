using System;
using System.ComponentModel;
using System.Collections.ObjectModel;
using System.Diagnostics;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Threading;

namespace Yrl.Client;

public partial class LocalCopyQueueWindow : Window
{
    private sealed class ViewRow : INotifyPropertyChanged
    {
        public string Source { get; }
        public string Destination { get; }
        public string Status { get; private set; }
        public string Digest { get; private set; }
        public event PropertyChangedEventHandler? PropertyChanged;
        internal ViewRow(LocalCopyRow row) { Source=LocalFileSelection.DisplayPath(row.Item.Source); Destination=LocalFileSelection.DisplayPath(row.Item.Destination); Status=Label(row); Digest=row.Sha256; }
        internal void Update(LocalCopyRow row,bool finished)
        {
            var status=Label(row); if(finished&&!Terminal(row.State))status=LocalUiText.T("Итог не подтверждён · последнее состояние: ","Outcome unconfirmed · last observed: ")+status; if(Status!=status){Status=status;PropertyChanged?.Invoke(this,new(nameof(Status)));}
            if(Digest!=row.Sha256){Digest=row.Sha256;PropertyChanged?.Invoke(this,new(nameof(Digest)));}
        }
    }
    private readonly ObservableCollection<ViewRow> _visible = new();
    private readonly LocalCopyItem[] _items;
    private readonly object _gate = new();
    private LocalCopyRow[] _snapshot;
    private CancellationTokenSource? _cancel;
    private CancellationTokenSource[]? _cancelItems;
    private bool _unexpected;
    private readonly DispatcherTimer _timer;
    private readonly Stopwatch _clock = new();
    private TransferRate _rate = new();
    private (int,LocalCopyState)? _ratePhase;
    internal LocalCopyQueueWindow(LocalCopyItem[] items)
    {
        _items=items;_snapshot=items.Select(i=>new LocalCopyRow(i,LocalCopyState.Queued)).ToArray();
        InitializeComponent();foreach(var row in _snapshot)_visible.Add(new ViewRow(row));Rows.ItemsSource=_visible;Rows.SelectedIndex=0;_timer=new DispatcherTimer { Interval=TimeSpan.FromMilliseconds(100) };_timer.Tick+=(_,_)=>RefreshRows();
        Closed+=(_,_)=>{_cancel?.Cancel();_timer.Stop();}; RefreshRows();
    }
    private static bool Terminal(LocalCopyState s) => s is not (LocalCopyState.Queued or LocalCopyState.Copying or LocalCopyState.Verifying);
    private static string Label(LocalCopyRow r) => r.State switch {
        LocalCopyState.Queued=>LocalUiText.T("В очереди","Queued"), LocalCopyState.Copying=>LocalUiText.T($"Копирование: {r.Done:N0} / {r.Item.Size:N0} Б",$"Copying: {r.Done:N0} / {r.Item.Size:N0} B"),
        LocalCopyState.Verifying=>LocalUiText.T($"Проверка: {r.Done:N0} / {r.Item.Size:N0} Б",$"Verifying: {r.Done:N0} / {r.Item.Size:N0} B"),LocalCopyState.Saved=>LocalUiText.T($"Сохранено: {r.Item.Size:N0} Б",$"Saved: {r.Item.Size:N0} B"),
        LocalCopyState.Exists=>LocalUiText.T("Имя занято — не заменено","Name exists — not replaced"),LocalCopyState.Cancelled=>LocalUiText.T("Отменено","Cancelled"),LocalCopyState.Skipped=>LocalUiText.T("Не начато","Not started"),
        LocalCopyState.NoSpace=>LocalUiText.T("Недостаточно свободного места — файл не сохранён","Insufficient free space — file not saved"),LocalCopyState.Uncertain=>LocalUiText.T("Неопределённый итог — проверьте назначение","Uncertain outcome — inspect destination"),LocalCopyState.Warning=>LocalUiText.T("Сохранено с предупреждением","Saved with warning"),_=>LocalUiText.T("Ошибка локального копирования","Local copy failed")};
    private void RefreshRows()
    {
        LocalCopyRow[] rows;lock(_gate)rows=_snapshot;
        bool finished=!Start.IsEnabled&&_cancel is null;
        for(int i=0;i<rows.Length;i++)_visible[i].Update(rows[i],finished);ShowDetail();
        var summary=LocalCopyQueue.Summarize(rows,finished);
        Overall.Maximum=rows.Length;Overall.Value=summary.Saved;
        string status=_unexpected?"uncertain":summary.Status;
        OutcomeText.Text=status switch {
            "waiting"=>LocalUiText.T("Ожидание подтверждения","Waiting for confirmation"),"running"=>LocalUiText.T("Локальная очередь выполняется","Local queue running"),
            "success"=>LocalUiText.T("Все файлы успешно сохранены","Successfully saved all files"),"partial_warning"=>LocalUiText.T("Сохранение с предупреждением — проверьте назначение","Saved with warning — inspect destination"),
            "partial_cancelled"=>LocalUiText.T("Частично сохранено · есть отменённые файлы","Partially saved · files cancelled"),"cancelled"=>LocalUiText.T("Есть отменённые файлы · нет подтверждённых копий","Files cancelled · no confirmed copies"),
            "partial_error"=>LocalUiText.T("Частично сохранено · есть ошибки","Partially saved · errors"),"error"=>LocalUiText.T("Ошибка · нет подтверждённых копий","Error · no confirmed copies"),
            "partial_conflict"=>LocalUiText.T("Частично сохранено · конфликт имён","Partially saved · name conflict"),"conflict"=>LocalUiText.T("Конфликт имён · нет подтверждённых копий","Name conflict · no confirmed copies"),
            _=>LocalUiText.T("Неопределённый итог — проверьте назначение","Uncertain outcome — inspect destination")};
        Summary.Text=LocalUiText.T($"Сохранено файлов {summary.Saved}/{summary.Total} · проверенные байты {summary.SavedBytes:N0}/{summary.TotalBytes:N0} Б · обработано {summary.Processed}/{summary.Total} · не начато {summary.Skipped}; отменено {summary.Cancelled}; конфликты {summary.Conflicts}; ошибки {summary.Failed} (нехватка места {summary.NoSpace}); предупреждения {summary.Warnings}; неопределённые {summary.Uncertain}.",$"Saved files {summary.Saved}/{summary.Total} · verified bytes {summary.SavedBytes:N0}/{summary.TotalBytes:N0} B · processed {summary.Processed}/{summary.Total} · not started {summary.Skipped}; cancelled {summary.Cancelled}; conflicts {summary.Conflicts}; errors {summary.Failed} (insufficient space {summary.NoSpace}); warnings {summary.Warnings}; uncertain {summary.Uncertain}.")+(finished?LocalUiText.T($" Без подтверждения: {summary.Unresolved}.",$" Unconfirmed: {summary.Unresolved}."):"")+(_cancel?.IsCancellationRequested==true?LocalUiText.T(" Отмена запрошена."," Cancellation requested."):"");
        var active=Array.FindIndex(rows,r=>r.State is LocalCopyState.Copying or LocalCopyState.Verifying);
        if(active<0 || _cancel is null || _cancel.IsCancellationRequested){_ratePhase=null;_rate=new();Speed.Text="";return;}
        var row=rows[active];var phase=(active,row.State);if(_ratePhase!=phase){_ratePhase=phase;_rate=new();}
        var estimate=_rate.Observe(_clock.Elapsed,(ulong)row.Done,(ulong)row.Item.Size);
        Speed.Text=estimate is TransferEstimate value?LocalUiText.T($"{value.BytesPerSecond/1024:N1} КиБ/с · До конца текущего этапа ≈ {value.SecondsRemaining:N0} с",$"{value.BytesPerSecond/1024:N1} KiB/s · Current phase ≈ {value.SecondsRemaining:N0} s remaining"):"";
    }
    private void Row_Changed(object sender,SelectionChangedEventArgs e){ShowDetail();}
    private void ShowDetail()
    {
        var row=Rows.SelectedItem as ViewRow;FullSource.Text=row?.Source??"";FullDestination.Text=row?.Destination??"";FullStatus.Text=row?.Status??"";FullDigest.Text=row?.Digest??"";
        int index=Rows.SelectedIndex;
        if(CancelItem is null)return;
        CancelItem.Content=LocalUiText.T("Отменить выбранный файл","Cancel selected file");
        lock(_gate)
            CancelItem.IsEnabled=index>=0&&_cancelItems is not null&&_cancel?.IsCancellationRequested==false&&
                !_cancelItems[index].IsCancellationRequested&&
                (_snapshot[index].State is LocalCopyState.Queued or LocalCopyState.Copying or LocalCopyState.Verifying);
    }
    private async void Start_Click(object sender,RoutedEventArgs e)
    {
        if(_cancel is not null || !Start.IsEnabled)return;
        var cancel=new CancellationTokenSource();_cancel=cancel;Start.IsEnabled=false;Cancel.IsEnabled=true;CloseButton.IsEnabled=false;_clock.Restart();_timer.Start();
        var itemSources=Array.ConvertAll(_items,_=>new CancellationTokenSource());
        var itemTokens=Array.ConvertAll(itemSources,item=>item.Token);
        _cancelItems=itemSources;
        var completion=new TaskCompletionSource<LocalCopyRow[]>(TaskCreationOptions.RunContinuationsAsynchronously);
        try
        {
            var writer=new Thread(()=>{try{completion.SetResult(LocalCopyQueue.Run(_items,cancel.Token,rows=>{lock(_gate)_snapshot=rows;},itemTokens));}catch(Exception ex){completion.SetException(ex);}}){IsBackground=false,Name="YRL-local-copy-queue"};
            writer.Start();var result=await completion.Task;lock(_gate)_snapshot=result;
        }
        catch(Exception){_unexpected=true;}
        finally
        {
            _timer.Stop();_cancel=null;_cancelItems=null;
            foreach(var item in itemSources)item.Dispose();
            cancel.Dispose();Cancel.IsEnabled=false;CloseButton.IsEnabled=true;RefreshRows();
            if(_unexpected||LocalCopyQueue.Summarize(_snapshot,true).RequiresNoRetryNotice)Summary.Text+=LocalUiText.T(" Повтор автоматически не выполняется."," No automatic retry.");
        }
    }
    private void Cancel_Click(object sender,RoutedEventArgs e){_cancel?.Cancel();Cancel.IsEnabled=false;RefreshRows();}
    private void CancelItem_Click(object sender,RoutedEventArgs e)
    {
        int index=Rows.SelectedIndex;
        if(CancelItem.IsEnabled&&index>=0)_cancelItems?[index].Cancel();
        ShowDetail();
    }
    private void Close_Click(object sender,RoutedEventArgs e)=>Close();
    private void Window_Closing(object? sender,CancelEventArgs e){if(_cancel is not null){e.Cancel=true;Cancel_Click(sender!,new RoutedEventArgs());}}
}

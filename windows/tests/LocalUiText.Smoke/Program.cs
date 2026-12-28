using System;
using System.Globalization;
using Yrl.Client;
int count=0;
void Check(bool ok,string name){if(!ok)throw new Exception(name);count++;}
Check(LocalUiText.T("Имя","Name",CultureInfo.GetCultureInfo("ru-RU"))=="Имя","ru");
Check(LocalUiText.T("Имя","Name",CultureInfo.GetCultureInfo("en-GB"))=="Name","en");
Check(LocalUiText.T("Имя","Name",CultureInfo.InvariantCulture)=="Имя","fallback");
CultureInfo.CurrentUICulture=CultureInfo.GetCultureInfo("en-US");Check(LocalUiText.CancelQueue=="_Cancel queue"&&LocalUiText.Destination=="Destination","en labels");
CultureInfo.CurrentUICulture=CultureInfo.GetCultureInfo("ru-RU");Check(LocalUiText.CancelQueue=="_Отменить очередь"&&LocalUiText.Destination=="Назначение","ru labels");
Check(LocalUiText.DigestIdle=="Сравнение не выполнялось."&&LocalUiText.AboutTitle=="О программе — YRL","ru local dialogs");
CultureInfo.CurrentUICulture=CultureInfo.GetCultureInfo("en-US");Check(LocalUiText.DigestMatch=="Entered digests match."&&LocalUiText.DigestMismatch=="Entered digests DO NOT match."&&LocalUiText.ClosePlain=="Close","en local dialogs");
Check(LocalUiText.IllustrationOffline.Contains("Local illustration only")&&LocalUiText.IllustrationStop=="Stop illustration","en illustration boundary");
CultureInfo.CurrentUICulture=CultureInfo.GetCultureInfo("ru-RU");Check(LocalUiText.IllustrationOffline.Contains("Только локальная иллюстрация")&&LocalUiText.IllustrationStop=="Остановить демонстрацию","ru illustration boundary");
Check(LocalUiText.SelectEligible=="Выбрать файлы в пределах лимита"&&LocalUiText.SelectVisible=="Выбрать всё"&&LocalUiText.ClearVisible=="Снять выбор"&&LocalUiText.FindVisible=="Найти"&&LocalUiText.RefreshDestination=="Обновить назначение"&&LocalUiText.NewLocalFolder=="Новая локальная папка в системном окне…"&&LocalUiText.NewLocalFolderTitle.Contains("Новая папка")&&LocalUiText.OpenLocalFolder=="Открыть локальную папку"&&LocalUiText.ParentLocalFolder=="На уровень выше"&&LocalUiText.ChooseSourceFolder=="Папка…"&&LocalUiText.RefreshSourceFolder=="Обновить папку источника","ru local actions");
CultureInfo.CurrentUICulture=CultureInfo.GetCultureInfo("en-US");Check(LocalUiText.SelectEligible=="Select files within limit"&&LocalUiText.SelectVisible=="Select all"&&LocalUiText.ClearVisible=="Clear selection"&&LocalUiText.FindVisible=="Find"&&LocalUiText.RefreshDestination=="Refresh destination"&&LocalUiText.NewLocalFolder=="New local folder in system dialog…"&&LocalUiText.NewLocalFolderTitle.Contains("New folder")&&LocalUiText.OpenLocalFolder=="Open local folder"&&LocalUiText.ParentLocalFolder=="Parent folder"&&LocalUiText.ChooseSourceFolder=="Folder…"&&LocalUiText.RefreshSourceFolder=="Refresh source folder","en local actions");
Check(LocalUiText.ScrollUp=="Scroll up"&&LocalUiText.ScrollDown=="Scroll down"&&LocalUiText.ScrollLeft=="Scroll left"&&LocalUiText.ScrollRight=="Scroll right"&&LocalUiText.ScrollPageUp=="Page up"&&LocalUiText.ScrollPageDown=="Page down"&&LocalUiText.ScrollPageLeft=="Page left"&&LocalUiText.ScrollPageRight=="Page right"&&LocalUiText.ScrollPosition=="Scroll position","en scrollbar access names");
CultureInfo.CurrentUICulture=CultureInfo.GetCultureInfo("ru-RU");Check(LocalUiText.ScrollUp=="Прокрутить вверх"&&LocalUiText.ScrollDown=="Прокрутить вниз"&&LocalUiText.ScrollLeft=="Прокрутить влево"&&LocalUiText.ScrollRight=="Прокрутить вправо"&&LocalUiText.ScrollPageUp=="На страницу вверх"&&LocalUiText.ScrollPageDown=="На страницу вниз"&&LocalUiText.ScrollPageLeft=="На страницу влево"&&LocalUiText.ScrollPageRight=="На страницу вправо"&&LocalUiText.ScrollPosition=="Положение прокрутки","ru scrollbar access names");
Console.WriteLine($"LOCAL_UI_TEXT_PASS={count}");

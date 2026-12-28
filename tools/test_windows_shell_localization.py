"""Presentation source checks only; MainWindow is not instantiated."""
import re
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]/'windows/Yrl.Client'

class WindowsShellLocalizationTests(unittest.TestCase):
    def test_main_labels_have_two_literal_languages(self):
        xaml=(ROOT/'MainWindow.xaml').read_text();root=ET.fromstring(xaml)
        definitions=dict((m[0],(m[1],m[2])) for m in re.findall(r'public static string (\w+) => LocalUiText\.T\("([^"\n]+)", "([^"\n]+)"\);',(ROOT/'ShellUiText.cs').read_text()))
        refs=set(re.findall(r'ShellUiText\.(\w+)',xaml))
        # Preserve every existing localized main action and explicitly include history.
        expected=set("About Account AddressHint AdvancedConnection CloseTerminal Columns ConnectHeading DesktopDemo DeviceKey Disconnect DisconnectFirst ExecutorKey GateKey History InputHint LocalDigest LocalFiles OpenTerminal Password Probe ProbeBoundary ProfileLabels Ready Resize Rows ServerAddress ServerFiles Settings SignIn Spa Startup TerminalPreview TrustRequirement Udp".split())
        self.assertEqual(refs,expected);self.assertTrue(refs<=set(definitions))
        self.assertEqual(definitions['History'],('История подключений','Connection history'))
        self.assertEqual(definitions['Settings'],('_Настройки','_Settings'))
        self.assertEqual(definitions['SignIn'],('Войти','Sign in'))
        self.assertEqual(definitions['ServerFiles'],('_Файлы сервера','_Server files'))
        self.assertEqual(definitions['Password'],('Пароль','Password'))
        self.assertFalse(any(re.search('[А-Яа-яЁё]',v) for e in root.iter() for v in e.attrib.values()))

    def test_files_window_uses_paired_labels(self):
        xaml=(ROOT/'FilesWindow.xaml').read_text();root=ET.fromstring(xaml)
        definitions=dict((m[0],(m[1],m[2])) for m in re.findall(r'public static string (\w+) => LocalUiText\.T\("([^"\n]+)", "([^"\n]+)"\);',(ROOT/'ShellUiText.cs').read_text()))
        refs=set(re.findall(r'ShellUiText\.(\w+)',xaml));self.assertEqual(len(refs),25);self.assertTrue(refs<=set(definitions));self.assertEqual(definitions['Download'],('_Скачать…','_Download…'));self.assertFalse(any(re.search('[А-Яа-яЁё]',v) for e in root.iter() for v in e.attrib.values()))

    def test_local_context_theme_styles_are_scoped_and_paired(self):
        key='{http://schemas.microsoft.com/winfx/2006/xaml}Key'
        expected={'NodeLocalContextStyle','NodeLocalMenuItemStyle'}
        for name in ('NodeTheme.xaml','NodeThemeLight.xaml'):
            with self.subTest(theme=name):
                root=ET.parse(ROOT/name).getroot()
                entries={node.attrib[key]:node for node in root if node.attrib.get(key) in expected}
                self.assertEqual(set(entries),expected)
                self.assertIn('NodePanel',ET.tostring(entries['NodeLocalContextStyle'],encoding='unicode'))
                self.assertIn('NodeInteraction',ET.tostring(entries['NodeLocalMenuItemStyle'],encoding='unicode'))
                self.assertIn('NodeMuted',ET.tostring(entries['NodeLocalMenuItemStyle'],encoding='unicode'))
        source=(ROOT/'LocalFilesPreviewWindow.xaml.cs').read_text()
        self.assertIn('SetResourceReference(StyleProperty, "NodeLocalContextStyle")',source)
        self.assertIn('SetResourceReference(StyleProperty, "NodeLocalMenuItemStyle")',source)

    def test_existing_main_settings_entry_and_startup_order(self):
        xaml=(ROOT/'PreferencesWindow.xaml').read_text();root=ET.fromstring(xaml)
        definitions={m[0]:(m[1],m[2]) for m in re.findall(r'public static string (\w+) => T\("([^"\n]+)",\s*"([^"\n]+)"\);',(ROOT/'LocalUiText.cs').read_text())}
        refs=set(re.findall(r'LocalUiText\.(\w+)',xaml));self.assertTrue(refs<=set(definitions));self.assertGreaterEqual(len(refs),12)
        self.assertFalse(any(re.search('[А-Яа-яЁё]',v) for e in root.iter() for v in e.attrib.values()))
        app=(ROOT/'App.xaml.cs').read_text();self.assertLess(app.index('PresentationPreferences.Startup.ApplyLanguage()'),app.index('ApplyTheme();\n        SystemParameters.StaticPropertyChanged'))
        self.assertIn('PresentationPreferences?.Startup',app)
        main=(ROOT/'MainWindow.xaml.cs').read_text();self.assertIn('Settings_Click(object sender,RoutedEventArgs e)=>CreatePreferencesWindow().ShowDialog()',main)
        self.assertNotIn('Native.',(ROOT/'PreferencesWindow.xaml.cs').read_text())


    def test_connection_status_remains_outside_scrolling_form(self):
        root=ET.parse(ROOT/'MainWindow.xaml').getroot()
        ns='{http://schemas.microsoft.com/winfx/2006/xaml/presentation}'
        key='{http://schemas.microsoft.com/winfx/2006/xaml}Name'
        named={item.attrib[key]:item for item in root.iter() if key in item.attrib}
        client=named['ClientView'];scroll=named['ClientScroll']
        self.assertEqual(client.tag,ns+'Grid')
        self.assertEqual(client.attrib['Visibility'],'Collapsed')
        self.assertEqual(scroll.attrib['Grid.Row'],'1')
        self.assertTrue(all(named[n] not in list(scroll.iter()) for n in ('Status','ConnectionHint','SettingsButton')))
        self.assertTrue(all(named[n] in list(scroll.iter()) for n in ('Host','Password','ConnectButton','TerminalPanel')))
        self.assertEqual(named['Status'].attrib['TextWrapping'],'Wrap')
        self.assertEqual(named['Status'].attrib['AutomationProperties.LiveSetting'],'Polite')
        self.assertEqual(named['ConnectionHint'].attrib['Visibility'],'Collapsed')


    def test_brand_and_actions_have_separate_header_rows(self):
        root=ET.parse(ROOT/'MainWindow.xaml').getroot()
        key='{http://schemas.microsoft.com/winfx/2006/xaml}Name'
        named={item.attrib[key]:item for item in root.iter() if key in item.attrib}
        parents={child:parent for parent in root.iter() for child in parent}
        brand=named['BrandTitle'];settings=named['SettingsButton']
        self.assertEqual(brand.attrib['Text'],'YANDI Remote Link')
        self.assertEqual(brand.attrib['TextWrapping'],'WrapWithOverflow')
        self.assertIsNot(parents[brand],parents[settings])
        self.assertIs(parents[parents[brand]],parents[parents[settings]])

    def test_advanced_connection_details_are_collapsed_but_available(self):
        root=ET.parse(ROOT/'MainWindow.xaml').getroot()
        ns='{http://schemas.microsoft.com/winfx/2006/xaml/presentation}'
        key='{http://schemas.microsoft.com/winfx/2006/xaml}Name'
        named={item.attrib[key]:item for item in root.iter() if key in item.attrib}
        advanced=named['AdvancedConnection']
        self.assertEqual(advanced.tag,ns+'Expander')
        self.assertEqual(advanced.attrib['IsExpanded'],'False')
        for n in ('DeviceKey','TcpPort','UdpPort','SpaPort','GatePin','ExecutorPin'):
            self.assertIn(named[n],list(advanced.iter()))
        for n in ('Host','Account','Password','ConnectButton'):
            self.assertNotIn(named[n],list(advanced.iter()))
        self.assertNotIn(named['Status'],list(advanced.iter()))
        self.assertIn('ShellUiText.TrustRequirement',(ROOT/'MainWindow.xaml').read_text())

    def test_advanced_port_labels_wrap_and_header_uses_theme(self):
        root=ET.parse(ROOT/'MainWindow.xaml').getroot()
        ns='{http://schemas.microsoft.com/winfx/2006/xaml/presentation}'
        key='{http://schemas.microsoft.com/winfx/2006/xaml}Name'
        named={item.attrib[key]:item for item in root.iter() if key in item.attrib}
        parents={child:parent for parent in root.iter() for child in parent}
        for col,prefix in enumerate(('Tcp','Udp','Spa')):
            label=named[prefix+'PortLabel'];field=named[prefix+'Port']
            self.assertEqual(label.attrib['TextWrapping'],'Wrap')
            self.assertEqual(label.attrib['Grid.Column'],str(col))
            self.assertEqual(field.attrib['Grid.Column'],str(col))
            self.assertEqual(field.attrib['Grid.Row'],'1')
            self.assertIs(parents[label],parents[field])
        advanced=named['AdvancedConnection']
        self.assertIn('NodeAdvancedExpanderStyle',advanced.attrib['Style'])
        theme=ET.parse(ROOT/'NodeDisclosure.xaml').getroot()
        style=next(item for item in theme if item.get('{http://schemas.microsoft.com/winfx/2006/xaml}Key')=='NodeAdvancedExpanderStyle')
        header=next(item for item in style.iter() if item.get(key)=='HeaderSite')
        self.assertEqual(header.tag,ns+'ToggleButton')
        self.assertIn('Mode=TwoWay',header.attrib['IsChecked'])
        self.assertEqual(header.attrib['Foreground'],'{DynamicResource NodeText}')
        self.assertIn('NodeAccent',ET.tostring(style,encoding='unicode'))

    def test_saved_profile_expander_uses_shared_theme(self):
        root=ET.parse(ROOT/'LocalProfileLabelsWindow.xaml').getroot()
        key='{http://schemas.microsoft.com/winfx/2006/xaml}Name'
        route=next(item for item in root.iter() if item.get(key)=='RouteExpander')
        self.assertEqual(route.get('Style'),'{DynamicResource NodeAdvancedExpanderStyle}')

    def test_local_profile_labels_do_not_connect(self):
        main=(ROOT/'MainWindow.xaml').read_text();self.assertIn('ProfileLabelsButton',main)
        self.assertIn('=>CreateLocalProfileLabelsWindow().ShowDialog()', (ROOT/'MainWindow.xaml.cs').read_text())
        dialog=(ROOT/'LocalProfileLabelsWindow.xaml.cs').read_text()
        self.assertNotIn('Native.',dialog);self.assertNotIn('IdentityStore',dialog)
        self.assertIn('LocalProfileLabelsWindow',dialog)

    def test_profile_labels_footer_is_outside_scrolling_editor(self):
        root=ET.parse(ROOT/'LocalProfileLabelsWindow.xaml').getroot()
        key='{http://schemas.microsoft.com/winfx/2006/xaml}Name'
        named={item.attrib[key]:item for item in root.iter() if key in item.attrib}
        scroll=named['LabelScroll']
        for name in ('Notice','Rows','LabelName','FavoriteButton'):
            self.assertIn(named[name],list(scroll.iter()))
        for name in ('Result','NewButton','SaveButton','RemoveButton','CloseButton'):
            self.assertNotIn(named[name],list(scroll.iter()))

    def test_profile_labels_header_and_long_name_use_theme(self):
        xaml=(ROOT/'LocalProfileLabelsWindow.xaml').read_text()
        self.assertIn('TargetType="{x:Type GridViewColumnHeader}"',xaml)
        self.assertIn('Value="{DynamicResource NodePanel}"',xaml)
        self.assertIn('Value="{DynamicResource NodeText}"',xaml)
        self.assertIn('ToolTip="{Binding Name}"',xaml)
        self.assertIn('TextTrimming="CharacterEllipsis"',xaml)

    def test_existing_local_file_manager_has_responsive_local_panes(self):
        root=ET.parse(ROOT/'LocalFilesPreviewWindow.xaml').getroot()
        key='{http://schemas.microsoft.com/winfx/2006/xaml}Name'
        named={item.attrib[key]:item for item in root.iter() if key in item.attrib}
        self.assertIn(named['LocalSourcePane'],list(named['FileLayout'].iter()))
        self.assertIn(named['LocalDestinationPane'],list(named['FileLayout'].iter()))
        self.assertIn(named['LocalFiles'],list(named['LocalSourcePane'].iter()))
        self.assertIn(named['DestinationFiles'],list(named['LocalDestinationPane'].iter()))
        self.assertEqual(named['PaneSelector'].attrib['Visibility'],'Collapsed')
        self.assertIn(named['ShowSourceButton'],list(named['PaneSelector'].iter()))
        self.assertIn(named['ShowDestinationButton'],list(named['PaneSelector'].iter()))
        source=(ROOT/'LocalFilesPreviewWindow.xaml.cs').read_text()
        self.assertIn('Grid.SetColumnSpan(LocalSourcePane,compact?3:1)',source)
        self.assertIn('Grid.SetColumnSpan(LocalDestinationPane,compact?3:1)',source)
        self.assertNotRegex(source,r'\bNative\.\w+')

    def test_local_file_manager_short_layout_retains_lists_and_path_tooltips(self):
        root=ET.parse(ROOT/'LocalFilesPreviewWindow.xaml').getroot()
        key='{http://schemas.microsoft.com/winfx/2006/xaml}Name'
        named={item.attrib[key]:item for item in root.iter() if key in item.attrib}
        for name in ('SourcePathDetails','DestinationPathDetails','LocalLayoutRoot'):
            self.assertIn(name,named)
        for name in ('LocalFiles','DestinationFiles'):
            self.assertTrue(any(x.attrib.get('ToolTip')=='{Binding FullPath}' for x in named[name].iter()))
        source=(ROOT/'LocalFilesPreviewWindow.xaml.cs').read_text()
        self.assertIn('SourcePathDetails.Visibility=shortLayout',source)
        self.assertIn('DestinationPathDetails.Visibility=shortLayout',source)
        self.assertIn('LocalLayoutRoot.SizeChanged',source)

    def test_short_local_file_layout_reduces_non_list_chrome(self):
        root=ET.parse(ROOT/'LocalFilesPreviewWindow.xaml').getroot()
        key='{http://schemas.microsoft.com/winfx/2006/xaml}Name'
        named={item.attrib[key]:item for item in root.iter() if key in item.attrib}
        for name in ('LocalHeader','LocalLogo','LocalLogoImage','LocalBrand','LocalOfflineNotice','LocalSearchRow','LocalFooter'):
            self.assertIn(name,named)
        source=(ROOT/'LocalFilesPreviewWindow.xaml.cs').read_text()
        for token in ('LocalLogo.Width=','LocalBrand.FontSize=','LocalSearchRow.Margin=','DestinationPath.Margin=','PaneSelector.Margin=','LocalFooter.Margin='):
            self.assertIn(token,source)

    def test_short_layout_activates_at_default_window_150_percent(self):
        source=(ROOT/'LocalFilesPreviewWindow.xaml.cs').read_text()
        import re
        match=re.search(r'ShortLayoutHeight\s*=\s*(\d+)',source)
        self.assertIsNotNone(match)
        cutoff=int(match.group(1))
        self.assertGreater(cutoff,551/1.5)
        self.assertLessEqual(cutoff,551)
        self.assertIn('LocalLayoutRoot.Margin.Bottom<ShortLayoutHeight',source)

    def test_local_queue_explicit_retry_notice_includes_terminal_uncertain(self):
        source=(ROOT/'LocalCopyQueueWindow.xaml.cs').read_text()
        model=(ROOT/'LocalCopyQueue.cs').read_text()
        self.assertIn('RequiresNoRetryNotice => Uncertain>0 || Unresolved>0',model)
        self.assertIn('LocalCopyQueue.Summarize(_snapshot,true).RequiresNoRetryNotice',source)
        self.assertIn('No automatic retry.',source)

    def test_windows_manual_selection_rejection_has_visible_localized_reason(self):
        root=ET.parse(ROOT/'LocalFilesPreviewWindow.xaml').getroot()
        key='{http://schemas.microsoft.com/winfx/2006/xaml}Name'
        named={item.attrib[key]:item for item in root.iter() if key in item.attrib}
        self.assertIn('SelectionHint',named,"manual invalid selection otherwise silently disables Copy")
        self.assertIn(named['SelectionHint'],list(named['LocalFooter'].iter()))
        self.assertEqual(named['SelectionHint'].attrib['Visibility'],'Collapsed')
        self.assertEqual(named['SelectionHint'].attrib['TextWrapping'],'Wrap')
        source=(ROOT/'LocalFilesPreviewWindow.xaml.cs').read_text()
        self.assertIn('LocalCopyQueue.SelectionBlock(',source)
        self.assertIn('SelectionHint.Visibility=hint.Length==0?Visibility.Collapsed:Visibility.Visible',source)
        self.assertIn('CopyButton.IsEnabled = _destination is not null && block==LocalSelectionBlock.None',source)
        for ru,en in (('Можно выбрать не более 32 файлов.','Select no more than 32 files.'),
                      ('Выберите доступные файлы до 512 МиБ каждый.','Select available files up to 512 MiB each.'),
                      ('Выбранные файлы превышают общий предел 2 ГиБ.','Selected files exceed the 2 GiB total limit.')):
            self.assertIn(f'LocalUiText.T("{ru}","{en}")',source)

    def test_windows_eligible_visible_selection_uses_existing_queue_bounds(self):
        source=(ROOT/'LocalFilesPreviewWindow.xaml.cs').read_text()
        model=(ROOT/'LocalCopyQueue.cs').read_text()
        self.assertIn('EligibleVisibleSources()',source)
        self.assertIn('ModifierKeys.Control | ModifierKeys.Shift',source)
        self.assertIn('LocalCopyQueue.SelectionFits',source)
        self.assertIn('IsEligibleSource',model)
        self.assertIn('rows.Sum(row=>row.Size!.Value)<=MaxTotal',model)
        self.assertIn('selection unchanged',source)

    def test_local_label_editor_requires_explicit_new_mode_after_deselection(self):
        source=(ROOT/'LocalProfileLabelsWindow.xaml.cs').read_text()
        self.assertIn('private bool _newMode;',source)
        self.assertIn('_selected is null&&!_newMode',source)
        self.assertIn('UpdateEditorAvailability()',source)
        self.assertIn('_newMode=true;',source)

    def test_windows_local_label_filter_preserves_hidden_draft(self):
        source=(ROOT/'LocalProfileLabelsWindow.xaml.cs').read_text()
        model=(ROOT/'LocalProfileMetadata.cs').read_text()
        xaml=(ROOT/'LocalProfileLabelsWindow.xaml').read_text()
        self.assertIn('x:Name="LabelSearch"',xaml)
        self.assertIn('x:Name="FavoritesOnly"',xaml)
        self.assertIn('Visible(string query,bool favoritesOnly)',model)
        self.assertIn('_hiddenEdit',source)
        self.assertIn('RebuildRows()',source)
        self.assertIn('if(_filtering)return;',source)
        self.assertIn('_book is null||_hiddenEdit||(_selected is null&&!_newMode)',source)

    def test_local_label_filter_checkbox_uses_themed_text_and_glyph(self):
        root=ET.parse(ROOT/'LocalProfileLabelsWindow.xaml').getroot()
        key='{http://schemas.microsoft.com/winfx/2006/xaml}Name'
        named={item.attrib[key]:item for item in root.iter() if key in item.attrib}
        self.assertEqual(named['FavoritesOnly'].attrib['Style'],'{DynamicResource LocalLabelFilterCheckBoxStyle}')
        self.assertEqual(named['FilterCheckBoxBorder'].attrib['Background'],'{DynamicResource NodePanel}')
        self.assertEqual(named['FilterCheckGlyph'].attrib['Stroke'],'{DynamicResource NodeAccent}')
        styles=[e for e in root.iter() if e.attrib.get('{http://schemas.microsoft.com/winfx/2006/xaml}Key')=='LocalLabelFilterCheckBoxStyle']
        self.assertEqual(len(styles),1)
        self.assertTrue(any(e.attrib.get('Property')=='Foreground' and e.attrib.get('Value')=='{DynamicResource NodeText}' for e in styles[0].iter()))

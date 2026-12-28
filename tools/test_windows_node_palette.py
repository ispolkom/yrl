"""Local WPF appearance palette, no native client or network execution."""
import unittest
from pathlib import Path
import xml.etree.ElementTree as ET

ROOT=Path(__file__).resolve().parents[1]
NS={"w":"http://schemas.microsoft.com/winfx/2006/xaml/presentation","x":"http://schemas.microsoft.com/winfx/2006/xaml"}
KEY="{"+NS["x"]+"}Key"

class NodePaletteTests(unittest.TestCase):
    def test_exact_light_roles_and_identical_style_structure(self):
        base=ROOT/"windows/Yrl.Client"
        dark=ET.parse(base/"NodeTheme.xaml").getroot();light=ET.parse(base/"NodeThemeLight.xaml").getroot()
        expected={"NodeCanvas":"#F5F7FA","NodePanel":"#FFFFFF","NodeText":"#18242E","NodeBorder":"#657789","NodeAccent":"#00796B","NodeInteraction":"#CDEEE7","NodeMuted":"#4C5966"}
        got={n.attrib[KEY]:n.attrib["Color"] for n in light.findall("w:SolidColorBrush",NS)}
        self.assertEqual(got,expected)
        for n in dark.findall("w:SolidColorBrush",NS):n.set("Color",expected[n.attrib[KEY]])
        self.assertEqual(ET.tostring(dark),ET.tostring(light))
    def test_light_text_contrast(self):
        def lum(h):
            c=[int(h[i:i+2],16)/255 for i in (1,3,5)];c=[x/12.92 if x<=.04045 else ((x+.055)/1.055)**2.4 for x in c]
            return sum(x*y for x,y in zip(c,(.2126,.7152,.0722)))
        for f,b in (("#18242E","#FFFFFF"),("#4C5966","#FFFFFF"),("#18242E","#CDEEE7"),("#00796B","#FFFFFF")):
            x,y=sorted((lum(f),lum(b)));self.assertGreaterEqual((y+.05)/(x+.05),4.5)

    def test_scrollbar_templates_shared_with_native_commands(self):
        base=ROOT/'windows/Yrl.Client'
        for name in ('NodeTheme.xaml','NodeThemeLight.xaml'):
            theme=ET.parse(base/name).getroot()
            self.assertEqual([d.attrib.get('Source') for d in theme.findall('w:ResourceDictionary.MergedDictionaries/w:ResourceDictionary',NS)],['NodeScrollBars.xaml','NodeDisclosure.xaml'])
        source=(base/'NodeScrollBars.xaml').read_text()
        theme=ET.fromstring(source)
        templates={x.attrib[KEY]:x for x in theme.findall('w:ControlTemplate',NS)}
        self.assertEqual(set(templates),{'NodeVerticalScrollBar','NodeHorizontalScrollBar'})
        for key,directions in [('NodeVerticalScrollBar',('Up','Down')),('NodeHorizontalScrollBar',('Left','Right'))]:
            template=templates[key];tracks=template.findall('.//w:Track',NS);self.assertEqual(len(tracks),1)
            self.assertEqual(tracks[0].attrib['{'+NS['x']+'}Name'],'PART_Track')
            self.assertEqual(tracks[0].attrib['IsDirectionReversed'],'True' if 'Vertical' in key else 'False')
            self.assertIn('Mode=TwoWay',tracks[0].attrib['Value'])
            commands={n.attrib['Command'] for n in template.findall('.//w:RepeatButton',NS)}
            self.assertEqual(commands,{f'{{x:Static ScrollBar.{step}{direction}Command}}' for step in ('Line','Page') for direction in directions})
            self.assertEqual(len(template.findall('.//w:Thumb',NS)),1)
        self.assertIn('DynamicResource NodeCanvas',source);self.assertIn('DynamicResource NodeBorder',source)
        self.assertIn('SystemParameters.VerticalScrollBarWidthKey',source);self.assertIn('SystemParameters.HorizontalScrollBarHeightKey',source)
        self.assertIn('SystemParameters.HighContrast',(base/'App.xaml.cs').read_text())
        self.assertIn('pack://application:,,,/Yrl.Client;component/',(base/'App.xaml.cs').read_text())

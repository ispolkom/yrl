import unittest
from desktop_layout import Rectangle, fitted_rectangle


class FitTests(unittest.TestCase):
    def test_equal_aspect(self):
        self.assertEqual(fitted_rectangle(640, 360, 1280, 720),
                         Rectangle(0, 0, 640, 360))

    def test_pillarbox(self):
        self.assertEqual(fitted_rectangle(400, 200, 100, 100),
                         Rectangle(100, 0, 200, 200))

    def test_letterbox(self):
        self.assertEqual(fitted_rectangle(200, 400, 100, 100),
                         Rectangle(0, 100, 200, 200))

    def test_invalid_dimension(self):
        for v in (0, -1, float('inf'), float('nan')):
            for i in range(4):
                dims = [100] * 4
                dims[i] = v
                self.assertIsNone(fitted_rectangle(*dims))

    def test_portrait_within_landscape(self):
        r = fitted_rectangle(960, 540, 720, 1280)
        self.assertAlmostEqual(r.width / r.height, 720 / 1280)
        self.assertGreaterEqual(r.x, 0)
        self.assertLessEqual(r.x + r.width, 960)
        self.assertLessEqual(r.y + r.height, 540)


if __name__ == '__main__':
    unittest.main()

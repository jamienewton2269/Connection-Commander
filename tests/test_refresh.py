import unittest
from unittest.mock import Mock,patch
from commander.refresh import run

class RefreshTests(unittest.TestCase):
    @patch("commander.refresh.connect")
    @patch("commander.refresh.refresh")
    def test_recovery(self,refresh,connect):
        stop=Mock()
        stop.is_set.return_value=False
        stop.wait.side_effect=[False,True]
        refresh.side_effect=[RuntimeError(),{"imported":2}]
        notify=Mock()
        run("unused",stop,notify,interval=5,max_backoff=20)
        self.assertEqual([c.args[0] for c in stop.wait.call_args_list],[10,5])
        self.assertFalse(notify.call_args_list[0].args[0]["ok"])
        self.assertTrue(notify.call_args_list[1].args[0]["ok"])
        self.assertEqual(connect.return_value.close.call_count,2)
    def test_invalid_interval(self):
        with self.assertRaises(ValueError):
            run("unused",Mock(),Mock(),interval=0)
    @patch("commander.refresh.connect")
    def test_already_stopped(self,connect):
        stop=Mock()
        stop.is_set.return_value=True
        run("unused",stop,Mock())
        connect.assert_not_called()

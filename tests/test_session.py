import unittest
from unittest.mock import Mock,patch
from commander.session import ScopedSession

class SessionTests(unittest.TestCase):
    def session(self,state,broker):
        return ScopedSession("/tmp","https://example.com",Mock(return_value={"state":state,"broker":broker}))
    @patch("commander.session.connect")
    def test_unknown_blocks_refresh(self,db):
        with self.assertRaises(RuntimeError): self.session("Running",None).refresh()
        db.assert_not_called()
    @patch("commander.session.connect")
    def test_mismatch_blocks_launch(self,db):
        with self.assertRaises(RuntimeError): self.session("Running","https://other.example.com").connect("a","ssh")
        db.assert_not_called()
    @patch("commander.session.connect")
    def test_stopped_blocks_ru(self,db):
        with self.assertRaises(RuntimeError): self.session("Stopped","https://example.com").connect("a","ru")
        db.assert_not_called()
    @patch("commander.session.refresh")
    @patch("commander.session.connect")
    def test_refresh(self,db,refresh):
        s=self.session("Running","https://example.com")
        s.refresh()
        refresh.assert_called_once_with(db.return_value,"tailscale",None)
        db.return_value.close.assert_called_once()
    @patch("commander.session.prepare")
    @patch("commander.session.connect")
    def test_recheck(self,db,prepare):
        s=self.session("Running","https://example.com")
        s.connect("a","ru")
        s.reader.return_value={"state":"Running","broker":"https://other.example.com"}
        with self.assertRaises(RuntimeError): s.connect("a","ru")
        prepare.assert_called_once()

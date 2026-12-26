import unittest
from commander.dashboard import display_rows

class DashboardTests(unittest.TestCase):
    def test_cached_status(self):
        n={"identity":"a","name":"Alpha","ipv4":"100.64.0.1","ipv6":None,"services":[{"name":"SSH"}]}
        self.assertEqual(display_rows([n],{})[0],("a","Alpha","100.64.0.1","","Unknown","SSH"))
    def test_online(self):
        n={"identity":"a","name":"Alpha","ipv4":None,"ipv6":None,"services":[]}
        self.assertEqual(display_rows([n],{"a":"Online"})[0][4],"Online")

import json, os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from core.scanner_scope import *

FIX = os.path.join(os.path.dirname(__file__), "fixtures",
                   "bounties_onchain_data.json")
A = "0x674Ee2FFe588c4b1Fde6D5481c55Ef6133004cbA"

class T(unittest.TestCase):
    def test_fixture_schema(self):
        d = json.load(open(FIX))
        self.assertEqual(d["summary"]["program_count"], 21)
        self.assertEqual(d["summary"]["contract_count"], 101)
        for p in d["programs"]:
            for k in ("program_name","platform","program_slug","contracts",
                      "assets_in_scope_count","chains_verified"):
                self.assertIn(k, p)
            for c in p["contracts"]:
                self.assertEqual(c["address"], checksum_address(c["address"]))
                self.assertTrue(c["listed_in_official_scope"])
                self.assertIn("onchain_verification", c)
    def test_checksum_and_extract(self):
        self.assertEqual(checksum_address(A.lower()), A)
        cs = extract_contracts([
            {"name":"X","url":f"https://arbiscan.io/address/{A}#code"},
            {"name":"dup","url":f"https://arbiscan.io/token/{A.lower()}"},
            {"name":"testnet","url":f"https://sepolia.etherscan.io/address/{A}"},
            {"name":"unknown","url":f"https://monadscan.com/address/{A}"},
            {"name":"tx","url":"https://etherscan.io/tx/0x"+"a"*64},
            {"name":"base","url":f"https://basescan.org/address/{A}?tab=contract"},
        ])
        self.assertEqual([(c["chain_id"]) for c in cs], [42161, 8453])
    def test_full_scope_not_sample(self):
        entries=[{"name":f"C{i}","url":f"https://etherscan.io/address/0x{i:040x}"}
                 for i in range(1,249)]
        self.assertEqual(len(extract_contracts(entries)), 248)
    def test_immunefi_parse_filter(self):
        page = r'xx {\"contentfulId\":\"1\",\"slug\":\"gmx\",\"project\":\"GMX\",\"maxBounty\":5000000,\"pausedAt\":null,\"inviteOnly\":false} yy'
        items = parse_immunefi_listing(page)
        self.assertEqual(items[0]["slug"], "gmx"); self.assertTrue(immunefi_active(items[0]))
        self.assertFalse(immunefi_active({**items[0], "pausedAt": "2026-01-01"}))
        scope = r'{"bounty":{"assets":[{"url":"https://arbiscan.io/address/'+A+r'","description":"ExchangeRouter","type":"smart_contract","addedAt":"2024-11-06"}],"programRewards":[]}}'
        # scope page in workflow is escaped in flight data
        b = parse_immunefi_scope(scope.replace('"', '\\"'))
        cs, hosts, sc = immunefi_contracts(b)
        self.assertEqual((len(cs), sc, cs[0]["chain_id"]), (1,1,42161))
    def test_hackenproof_nuxt(self):
        flat=[{"title":1,"state":2,"activityStatus":3,"scopes":5},
              "Prog","published",{"name":4},"Active",
              [{"target":6,"target_description":7,"title":8,"out_of_scope":9}],
              f"https://basescan.org/address/{A}","Vault","Smart Contract",False]
        page='<script id="__NUXT_DATA__">'+json.dumps(flat)+'</script>'
        prog=parse_hackenproof_program(page)
        self.assertTrue(hackenproof_active(prog))
        cs,_,_=hackenproof_contracts(prog); self.assertEqual(cs[0]["chain_id"],8453)
        self.assertEqual(hackenproof_slugs("<loc>https://hackenproof.com/programs/abc</loc>"),["abc"])
    def test_cantina_sherlock(self):
        item={"status":"live","kind":"public_bounty","instructions":
              f"| Vault | https://etherscan.io/address/{A} |",
              "assetGroups":[{"outOfScope":False,"assets":[
                  {"name":"P","reference":f"https://polygonscan.com/address/{A}"}],
                  "description":f'<table><tr><td>Coin</td><td><a href="https://basescan.org/address/{A}">x</a></td></tr></table>',
                  "subGroups":[]},
                 {"outOfScope":True,"assets":[{"name":"Out","reference":f"https://etherscan.io/address/{A}"}]}]}
        self.assertTrue(cantina_active(item))
        cs,_,_=cantina_contracts(item)
        self.assertEqual(sorted(c["chain_id"] for c in cs),[1,137,8453])
        cs,_,_=sherlock_contracts({"scope":{"contracts":[
            {"network":"BASE","address":A,"display_name":"V"},
            {"network":"SOLANA","address":A,"display_name":"S"}],
            "urls":[{"name":"E","url":f"https://etherscan.io/address/{A}"}]}})
        self.assertEqual(sorted(c["chain_id"] for c in cs),[1,8453])
    def test_verify_mock_rpc_proxy(self):
        cs=extract_contracts([{"name":"X","url":f"https://etherscan.io/address/{A}"}])
        impl="0x"+"0"*24+"1111111111111111111111111111111111111111"
        def post(url,payload):
            out=[]
            for r in payload:
                m=r["method"]
                v={"eth_chainId":"0x1","eth_blockNumber":"0x10",
                   "eth_getBlockByNumber":{"timestamp":"0x1"},
                   "eth_getCode":"0x6000","eth_getBalance":"0xde0b6b3a7640000",
                   "eth_getStorageAt":impl}[m]
                out.append({"id":r["id"],"result":v})
            return out
        verify_contracts(cs,post)
        v=cs[0]["onchain_verification"]
        self.assertTrue(v["has_bytecode"] and v["is_eip1967_proxy"])
        self.assertEqual(v["native_balance"],1.0)
        self.assertTrue(v["eip1967_implementation"]["has_code"])
if __name__=="__main__":
    unittest.main()

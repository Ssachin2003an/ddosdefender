import requests
import sys
import json
from datetime import datetime
from urllib.parse import quote

class DDoSDefenderAPITester:
    def __init__(self, base_url="https://ddos-defender-6.preview.emergentagent.com"):
        self.base_url = base_url
        self.api_url = f"{base_url}/api"
        self.tests_run = 0
        self.tests_passed = 0
        self.test_results = []

    def log_test(self, name, success, details=""):
        """Log test result"""
        self.tests_run += 1
        if success:
            self.tests_passed += 1
            print(f"✅ {name} - PASSED")
        else:
            print(f"❌ {name} - FAILED: {details}")
        
        self.test_results.append({
            "test": name,
            "success": success,
            "details": details
        })

    def test_api_root(self):
        """Test API root endpoint"""
        try:
            response = requests.get(f"{self.api_url}/", timeout=10)
            success = response.status_code == 200
            data = response.json() if success else {}
            
            if success and "DDoS Defender API" in data.get("message", ""):
                self.log_test("API Root Endpoint", True)
                return True
            else:
                self.log_test("API Root Endpoint", False, f"Status: {response.status_code}, Data: {data}")
                return False
        except Exception as e:
            self.log_test("API Root Endpoint", False, str(e))
            return False

    def test_check_endpoint_valid_url(self):
        """Test /api/check with valid URL"""
        test_url = "https://httpbin.org/status/200"
        payload = {"url": test_url}
        
        try:
            response = requests.post(f"{self.api_url}/check", json=payload, timeout=30)
            success = response.status_code == 200
            
            if success:
                data = response.json()
                required_fields = ["id", "url", "verdict", "score", "reasons", "metrics", "mitigation_steps", "timestamp"]
                missing_fields = [field for field in required_fields if field not in data]
                
                if not missing_fields:
                    # Check metrics structure
                    metrics = data.get("metrics", {})
                    metric_fields = ["error_rate", "successful_requests", "failed_requests"]
                    missing_metric_fields = [field for field in metric_fields if field not in metrics]
                    
                    if not missing_metric_fields:
                        self.log_test("Check Endpoint - Valid URL", True, f"Verdict: {data.get('verdict')}")
                        return True, data
                    else:
                        self.log_test("Check Endpoint - Valid URL", False, f"Missing metric fields: {missing_metric_fields}")
                        return False, {}
                else:
                    self.log_test("Check Endpoint - Valid URL", False, f"Missing fields: {missing_fields}")
                    return False, {}
            else:
                self.log_test("Check Endpoint - Valid URL", False, f"Status: {response.status_code}, Response: {response.text}")
                return False, {}
                
        except Exception as e:
            self.log_test("Check Endpoint - Valid URL", False, str(e))
            return False, {}

    def test_check_endpoint_invalid_url(self):
        """Test /api/check with invalid URL (no http/https)"""
        test_url = "google.com"  # Missing protocol
        payload = {"url": test_url}
        
        try:
            response = requests.post(f"{self.api_url}/check", json=payload, timeout=10)
            success = response.status_code == 400  # Should return 400 for invalid URL
            
            if success:
                self.log_test("Check Endpoint - Invalid URL", True, "Correctly rejected URL without protocol")
                return True
            else:
                self.log_test("Check Endpoint - Invalid URL", False, f"Status: {response.status_code}, Expected: 400")
                return False
                
        except Exception as e:
            self.log_test("Check Endpoint - Invalid URL", False, str(e))
            return False

    def test_history_endpoint(self, test_url="https://httpbin.org/status/200"):
        """Test /api/history endpoint"""
        try:
            # URL encode the test URL for the path parameter
            encoded_url = quote(test_url, safe='')
            response = requests.get(f"{self.api_url}/history/{encoded_url}", timeout=10)
            success = response.status_code == 200
            
            if success:
                data = response.json()
                if isinstance(data, list):
                    self.log_test("History Endpoint", True, f"Retrieved {len(data)} historical records")
                    return True, data
                else:
                    self.log_test("History Endpoint", False, "Response is not a list")
                    return False, []
            else:
                self.log_test("History Endpoint", False, f"Status: {response.status_code}")
                return False, []
                
        except Exception as e:
            self.log_test("History Endpoint", False, str(e))
            return False, []

    def test_verdict_classification(self):
        """Test different verdict classifications"""
        # Test with a reliable URL that should return "Normal"
        test_urls = [
            "https://httpbin.org/status/200",  # Should be normal
            "https://httpbin.org/delay/1",     # Might show some latency
        ]
        
        verdicts_found = set()
        
        for url in test_urls:
            try:
                payload = {"url": url}
                response = requests.post(f"{self.api_url}/check", json=payload, timeout=30)
                
                if response.status_code == 200:
                    data = response.json()
                    verdict = data.get("verdict")
                    verdicts_found.add(verdict)
                    print(f"  URL: {url} -> Verdict: {verdict}")
                    
            except Exception as e:
                print(f"  Error testing {url}: {e}")
        
        if verdicts_found:
            self.log_test("Verdict Classification", True, f"Found verdicts: {list(verdicts_found)}")
            return True
        else:
            self.log_test("Verdict Classification", False, "No verdicts returned")
            return False

    def test_baseline_functionality(self):
        """Test baseline EWMA functionality by making multiple requests"""
        test_url = "https://httpbin.org/status/200"
        payload = {"url": test_url}
        baselines = []
        
        try:
            # Make 3 requests to build baseline
            for i in range(3):
                response = requests.post(f"{self.api_url}/check", json=payload, timeout=30)
                if response.status_code == 200:
                    data = response.json()
                    baseline = data.get("baseline")
                    if baseline:
                        baselines.append(baseline)
                        print(f"  Request {i+1}: Sample count: {baseline.get('sample_count')}, EWMA Latency: {baseline.get('ewma_latency', 0):.1f}ms")
            
            if len(baselines) >= 2:
                # Check if sample count is increasing
                sample_counts = [b.get("sample_count", 0) for b in baselines]
                if sample_counts[-1] > sample_counts[0]:
                    self.log_test("Baseline EWMA Functionality", True, f"Sample count increased from {sample_counts[0]} to {sample_counts[-1]}")
                    return True
                else:
                    self.log_test("Baseline EWMA Functionality", False, f"Sample count not increasing: {sample_counts}")
                    return False
            else:
                self.log_test("Baseline EWMA Functionality", False, f"Only got {len(baselines)} baselines")
                return False
                
        except Exception as e:
            self.log_test("Baseline EWMA Functionality", False, str(e))
            return False

    def run_all_tests(self):
        """Run all backend tests"""
        print("🚀 Starting DDoS Defender Backend API Tests")
        print("=" * 50)
        
        # Test API availability
        if not self.test_api_root():
            print("❌ API not available, stopping tests")
            return False
        
        # Test check endpoint with valid URL
        success, check_data = self.test_check_endpoint_valid_url()
        if not success:
            print("❌ Check endpoint failed, stopping tests")
            return False
        
        # Test check endpoint with invalid URL
        self.test_check_endpoint_invalid_url()
        
        # Test history endpoint
        self.test_history_endpoint()
        
        # Test verdict classification
        self.test_verdict_classification()
        
        # Test baseline functionality
        self.test_baseline_functionality()
        
        # Print summary
        print("\n" + "=" * 50)
        print(f"📊 Test Summary: {self.tests_passed}/{self.tests_run} tests passed")
        
        if self.tests_passed == self.tests_run:
            print("🎉 All tests passed!")
            return True
        else:
            print(f"⚠️  {self.tests_run - self.tests_passed} tests failed")
            return False

def main():
    tester = DDoSDefenderAPITester()
    success = tester.run_all_tests()
    
    # Save detailed results
    results = {
        "timestamp": datetime.now().isoformat(),
        "total_tests": tester.tests_run,
        "passed_tests": tester.tests_passed,
        "success_rate": (tester.tests_passed / tester.tests_run * 100) if tester.tests_run > 0 else 0,
        "test_details": tester.test_results
    }
    
    with open("/app/backend_test_results.json", "w") as f:
        json.dump(results, f, indent=2)
    
    return 0 if success else 1

if __name__ == "__main__":
    sys.exit(main())
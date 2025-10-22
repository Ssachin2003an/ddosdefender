import { useState } from "react";
import "@/App.css";
import { BrowserRouter, Routes, Route } from "react-router-dom";
import axios from "axios";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Loader2, Shield, AlertTriangle, CheckCircle, Activity } from "lucide-react";
import { LineChart, Line, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer } from 'recharts';
import { toast } from "sonner";

const BACKEND_URL = process.env.REACT_APP_BACKEND_URL;
const API = `${BACKEND_URL}/api`;

const Home = () => {
  const [url, setUrl] = useState("");
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState(null);
  const [history, setHistory] = useState([]);

  const handleCheck = async () => {
    if (!url.trim()) {
      toast.error("Please enter a URL");
      return;
    }

    if (!url.startsWith('http://') && !url.startsWith('https://')) {
      toast.error("URL must start with http:// or https://");
      return;
    }

    setLoading(true);
    try {
      const response = await axios.post(`${API}/check`, { url: url.trim() });
      setResult(response.data);
      
      // Fetch history
      const historyResponse = await axios.get(`${API}/history/${encodeURIComponent(url.trim())}`);
      setHistory(historyResponse.data);
      
      toast.success("Analysis complete");
    } catch (error) {
      console.error("Error checking URL:", error);
      toast.error(error.response?.data?.detail || "Failed to check URL");
    } finally {
      setLoading(false);
    }
  };

  const getVerdictColor = (verdict) => {
    if (verdict === "Normal") return "verdict-normal";
    if (verdict === "Possible DDoS") return "verdict-possible";
    return "verdict-likely";
  };

  const getVerdictIcon = (verdict) => {
    if (verdict === "Normal") return <CheckCircle className="w-8 h-8" />;
    if (verdict === "Possible DDoS") return <AlertTriangle className="w-8 h-8" />;
    return <Shield className="w-8 h-8" />;
  };

  const chartData = history.map((item, index) => ({
    check: `#${history.length - index}`,
    latency: item.metrics.latency_ms || 0,
    errorRate: (item.metrics.error_rate * 100).toFixed(1)
  })).reverse();

  return (
    <div className="min-h-screen cyber-bg">
      {/* Animated grid background */}
      <div className="cyber-grid"></div>
      
      {/* Legal Disclaimer Banner */}
      <div className="disclaimer-banner">
        <div className="container mx-auto px-4 py-3 text-center text-sm">
          ⚠️ <strong>For authorized use only.</strong> Test only websites you own or have explicit permission to probe.
        </div>
      </div>

      {/* Main Content */}
      <div className="container mx-auto px-4 py-12 relative z-10">
        {/* Header */}
        <div className="text-center mb-12 animate-fade-in">
          <div className="flex items-center justify-center gap-3 mb-4">
            <Shield className="w-12 h-12 text-cyber-green" />
            <h1 className="title-text">DDoS Defender</h1>
          </div>
          <p className="subtitle-text">
            Safe, non-invasive DDoS attack detection and prevention guidance
          </p>
        </div>

        {/* Input Section */}
        <Card className="glass-card max-w-3xl mx-auto mb-8 animate-slide-up" data-testid="input-card">
          <CardContent className="pt-6">
            <div className="flex flex-col sm:flex-row gap-4">
              <Input
                data-testid="url-input"
                type="text"
                placeholder="Enter your website URL (http or https)"
                value={url}
                onChange={(e) => setUrl(e.target.value)}
                onKeyPress={(e) => e.key === 'Enter' && handleCheck()}
                className="cyber-input flex-1"
                disabled={loading}
              />
              <Button
                data-testid="check-button"
                onClick={handleCheck}
                disabled={loading}
                className="cyber-button min-w-[180px]"
              >
                {loading ? (
                  <>
                    <Loader2 className="mr-2 h-4 w-4 animate-spin" />
                    Analyzing...
                  </>
                ) : (
                  <>
                    <Activity className="mr-2 h-4 w-4" />
                    Check for Attacks
                  </>
                )}
              </Button>
            </div>
          </CardContent>
        </Card>

        {/* Results Section */}
        {result && (
          <div className="max-w-6xl mx-auto space-y-6 animate-fade-in">
            {/* Verdict Card */}
            <Card className={`glass-card verdict-card ${getVerdictColor(result.verdict)}`} data-testid="verdict-card">
              <CardHeader>
                <div className="flex items-center gap-4">
                  <div className="verdict-icon">
                    {getVerdictIcon(result.verdict)}
                  </div>
                  <div>
                    <CardTitle className="text-2xl" data-testid="verdict-title">{result.verdict}</CardTitle>
                    <CardDescription className="text-base mt-1">
                      Threat Score: <span className="font-bold text-white">{result.score.toFixed(1)}</span> / 100
                    </CardDescription>
                  </div>
                </div>
              </CardHeader>
              <CardContent>
                <div className="space-y-4">
                  <div>
                    <h3 className="text-sm font-semibold text-gray-400 mb-2">Analysis Results:</h3>
                    <ul className="space-y-2">
                      {result.reasons.map((reason, idx) => (
                        <li key={idx} className="flex items-start gap-2 text-sm" data-testid={`reason-${idx}`}>
                          <span className="text-cyber-green mt-1">▸</span>
                          <span>{reason}</span>
                        </li>
                      ))}
                    </ul>
                  </div>

                  <div className="grid grid-cols-2 md:grid-cols-4 gap-4 pt-4 border-t border-gray-700/50">
                    <div className="metric-box" data-testid="metric-successful">
                      <div className="metric-label">Successful</div>
                      <div className="metric-value">{result.metrics.successful_requests}/{result.metrics.successful_requests + result.metrics.failed_requests}</div>
                    </div>
                    <div className="metric-box" data-testid="metric-error-rate">
                      <div className="metric-label">Error Rate</div>
                      <div className="metric-value">{(result.metrics.error_rate * 100).toFixed(0)}%</div>
                    </div>
                    <div className="metric-box" data-testid="metric-latency">
                      <div className="metric-label">Latency</div>
                      <div className="metric-value">{result.metrics.latency_ms ? `${result.metrics.latency_ms.toFixed(0)}ms` : 'N/A'}</div>
                    </div>
                    <div className="metric-box" data-testid="metric-dns">
                      <div className="metric-label">DNS Time</div>
                      <div className="metric-value">{result.metrics.dns_time_ms ? `${result.metrics.dns_time_ms.toFixed(0)}ms` : 'Failed'}</div>
                    </div>
                  </div>
                </div>
              </CardContent>
            </Card>

            {/* Mitigation Steps */}
            <Card className="glass-card" data-testid="mitigation-card">
              <CardHeader>
                <CardTitle className="text-xl flex items-center gap-2">
                  <Shield className="w-5 h-5 text-cyber-cyan" />
                  Recommended Actions
                </CardTitle>
              </CardHeader>
              <CardContent>
                <ul className="space-y-3">
                  {result.mitigation_steps.map((step, idx) => (
                    <li key={idx} className="flex items-start gap-3 p-3 rounded-lg bg-gray-800/30 border border-gray-700/30" data-testid={`mitigation-${idx}`}>
                      <span className="text-cyber-cyan text-lg mt-0.5">•</span>
                      <span className="text-sm">{step}</span>
                    </li>
                  ))}
                </ul>
              </CardContent>
            </Card>

            {/* Charts */}
            {history.length > 1 && (
              <Card className="glass-card" data-testid="chart-card">
                <CardHeader>
                  <CardTitle className="text-xl">Historical Metrics</CardTitle>
                  <CardDescription>Last {history.length} checks</CardDescription>
                </CardHeader>
                <CardContent>
                  <div className="h-64" style={{ minHeight: '256px' }}>
                    <ResponsiveContainer width="100%" height="100%" minHeight={256}>
                      <LineChart data={chartData}>
                        <CartesianGrid strokeDasharray="3 3" stroke="#374151" />
                        <XAxis dataKey="check" stroke="#9CA3AF" />
                        <YAxis stroke="#9CA3AF" />
                        <Tooltip
                          contentStyle={{
                            backgroundColor: '#1F2937',
                            border: '1px solid #374151',
                            borderRadius: '8px'
                          }}
                        />
                        <Line
                          type="monotone"
                          dataKey="latency"
                          stroke="#10B981"
                          strokeWidth={2}
                          name="Latency (ms)"
                          dot={{ fill: '#10B981', r: 4 }}
                        />
                      </LineChart>
                    </ResponsiveContainer>
                  </div>
                </CardContent>
              </Card>
            )}

            {/* Baseline Info */}
            {result.baseline && (
              <Alert className="glass-card border-cyber-green/30" data-testid="baseline-alert">
                <Activity className="h-4 w-4" />
                <AlertDescription>
                  <strong>Baseline:</strong> Avg latency: {result.baseline.ewma_latency.toFixed(0)}ms | 
                  Avg error rate: {(result.baseline.ewma_error_rate * 100).toFixed(1)}% | 
                  Samples: {result.baseline.sample_count}
                </AlertDescription>
              </Alert>
            )}
          </div>
        )}

        {/* Info Card - shown when no results */}
        {!result && !loading && (
          <Card className="glass-card max-w-3xl mx-auto animate-fade-in" data-testid="info-card">
            <CardHeader>
              <CardTitle className="text-xl">How It Works</CardTitle>
            </CardHeader>
            <CardContent className="space-y-4 text-sm text-gray-300">
              <p>
                DDoS Defender performs <strong>safe, lightweight checks</strong> (max 3 requests, 2s timeout) to detect potential DDoS attacks:
              </p>
              <ul className="space-y-2 ml-4">
                <li>✓ DNS resolution time measurement</li>
                <li>✓ TCP connection health check</li>
                <li>✓ HTTP response latency analysis</li>
                <li>✓ Error rate monitoring</li>
                <li>✓ Baseline comparison using EWMA</li>
              </ul>
              <p className="text-xs text-gray-400 pt-4 border-t border-gray-700/50">
                This tool is for educational and authorized testing only. Never use it to scan websites without permission.
              </p>
            </CardContent>
          </Card>
        )}
      </div>
    </div>
  );
};

function App() {
  return (
    <div className="App">
      <BrowserRouter>
        <Routes>
          <Route path="/" element={<Home />} />
        </Routes>
      </BrowserRouter>
    </div>
  );
}

export default App;

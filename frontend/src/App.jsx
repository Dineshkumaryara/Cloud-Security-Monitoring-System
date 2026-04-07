import React, { useEffect, useState } from 'react';
import axios from 'axios';
import { Shield, Download, Activity, AlertTriangle, ShieldAlert } from 'lucide-react';
import {
  Chart as ChartJS, CategoryScale, LinearScale, BarElement, ArcElement, Title, Tooltip, Legend
} from 'chart.js';
import { Bar, Doughnut } from 'react-chartjs-2';
import jsPDF from 'jspdf';
import 'jspdf-autotable';
import './index.css';

ChartJS.register(CategoryScale, LinearScale, BarElement, ArcElement, Title, Tooltip, Legend);

function App() {
  const [stats, setStats] = useState({ total_logs: 0, total_alerts: 0, severity_stats: {} });
  const [alerts, setAlerts] = useState([]);

  const fetchData = async () => {
    try {
      const [statsRes, alertsRes] = await Promise.all([
        axios.get('http://localhost:8000/api/stats'),
        axios.get('http://localhost:8000/api/alerts?limit=50')
      ]);
      setStats(statsRes.data);
      setAlerts(alertsRes.data);
    } catch (e) {
      console.error("Error fetching data", e);
    }
  };

  useEffect(() => {
    fetchData();
    const interval = setInterval(fetchData, 3000);
    return () => clearInterval(interval);
  }, []);

  const generatePDF = () => {
    const doc = new jsPDF();
    doc.setFont("helvetica", "bold");
    doc.text("Cloud Security Threat Report", 14, 22);
    doc.setFontSize(12);
    doc.setFont("helvetica", "normal");
    doc.text(`Generated on: ${new Date().toLocaleString()}`, 14, 32);
    doc.text(`Total Events Monitored: ${stats.total_logs}`, 14, 40);
    doc.text(`Total Threats Detected: ${stats.total_alerts}`, 14, 48);
    
    doc.autoTable({
      startY: 55,
      head: [['Timestamp', 'Source IP', 'Attack Type', 'Severity']],
      body: alerts.map(a => [
        new Date(a.timestamp).toLocaleString(),
        a.source_ip,
        a.attack_type,
        a.severity
      ]),
      theme: 'grid',
      headStyles: { fillColor: [59, 130, 246] }
    });
    
    doc.save('Security_Report.pdf');
  };

  const severityData = {
    labels: Object.keys(stats.severity_stats || {}),
    datasets: [{
      data: Object.values(stats.severity_stats || {}),
      backgroundColor: ['#ef4444', '#f97316', '#3b82f6', '#4ade80'],
      borderWidth: 0,
    }]
  };

  const chartOptions = {
    plugins: {
      legend: { position: 'bottom', labels: { color: '#e2e8f0'} }
    },
    cutout: '70%',
    maintainAspectRatio: false
  };

  const attackTypes = alerts.reduce((acc, alert) => {
      acc[alert.attack_type] = (acc[alert.attack_type] || 0) + 1;
      return acc;
  }, {});
  
  const barData = {
      labels: Object.keys(attackTypes),
      datasets: [{
          label: 'Frequency',
          data: Object.values(attackTypes),
          backgroundColor: '#3b82f6',
          borderRadius: 4
      }]
  };

  const barOptions = {
      plugins: { legend: { display: false } },
      maintainAspectRatio: false,
      scales: {
          y: { ticks: { color: '#94a3b8' }, grid: { color: 'rgba(255,255,255,0.05)' } },
          x: { ticks: { color: '#94a3b8' }, grid: { display: false } }
      }
  };

  return (
    <div className="dashboard-container">
      <header>
        <div className="logo-section">
          <Shield size={32} color="#4ade80" />
          <h1>CloudSentinel </h1>
        </div>
        <button className="btn-primary" onClick={generatePDF}>
          <Download size={18} />
          Export PDF
        </button>
      </header>

      <div className="stats-grid">
        <div className="glass-panel stat-card">
          <span><Activity size={16} style={{display:'inline', marginBottom:'-3px'}}/> Events Monitored</span>
          <h2>{stats.total_logs.toLocaleString()}</h2>
        </div>
        <div className="glass-panel stat-card critical">
          <span><ShieldAlert size={16} style={{display:'inline', marginBottom:'-3px'}}/> Total Threats</span>
          <h2>{stats.total_alerts.toLocaleString()}</h2>
        </div>
        <div className="glass-panel stat-card high">
          <span>Critical Alerts</span>
          <h2>{stats.severity_stats['Critical'] || 0}</h2>
        </div>
        <div className="glass-panel stat-card medium">
          <span>Anomalies Detected</span>
          <h2>{stats.severity_stats['Medium'] || 0}</h2>
        </div>
      </div>

      <div className="charts-grid">
        <div className="glass-panel">
          <h3>Attack Distribution</h3>
          <div style={{height: '300px', width: '100%'}}>
            {Object.keys(attackTypes).length > 0 ? (
                <Bar data={barData} options={barOptions} />
            ) : (
                <p className="text-dim" style={{textAlign: 'center', marginTop: '100px'}}>No attacks detected yet.</p>
            )}
          </div>
        </div>
        
        <div className="glass-panel">
          <h3>Severity Breakdown</h3>
          <div style={{height: '300px', width: '100%', display: 'flex', alignItems: 'center', justifyContent: 'center'}}>
            {Object.keys(stats.severity_stats || {}).length > 0 ? (
                <Doughnut data={severityData} options={chartOptions} />
            ) : (
                <p className="text-dim">Awaiting data...</p>
            )}
          </div>
        </div>
      </div>

      <div className="glass-panel">
        <div className="list-header">
          <h3><AlertTriangle size={20} color="#f97316"/> Real-time Threat Feed</h3>
          <div className="badge medium">Live</div>
        </div>
        <div className="event-list">
          {alerts.map((alert, idx) => (
            <div key={idx} className={`event-item ${alert.severity?.toLowerCase()}`}>
              <div className="event-top">
                <span className="threat-desc">{alert.attack_type}</span>
                <span className={`badge ${alert.severity?.toLowerCase()}`}>{alert.severity}</span>
              </div>
              <div className="event-top">
                <span className="event-ip">Src IP: {alert.source_ip}</span>
                <span className="text-small">{new Date(alert.timestamp).toLocaleString()}</span>
              </div>
              <div className="text-small">{alert.description}</div>
              {alert.mitigation && (
                  <div className="mitigation-text">🛠 Action: {alert.mitigation}</div>
              )}
            </div>
          ))}
          {alerts.length === 0 && (
              <p className="text-dim" style={{padding: '1rem'}}>No threat events detected in the current session.</p>
          )}
        </div>
      </div>
    </div>
  );
}

export default App;

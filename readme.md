[✔️] 1. Packet Capture & Parsing

[✔️] 2. Flow Builder (5-Tuple Aggregation)

[✔️] 3. Flow Feature Extraction

[   ] 4. Anomaly Detection Engine

Unsupervised ML Models

 IsolationForest (default)

 LocalOutlierFactor (LOF)

 Optional:

 One-Class SVM

 DBSCAN

Rule-Based Detection

 Port-scan detector (many ports → one host)

 High-volume burst detector

 New MAC/IP discovery

 Excessive SYN without ACK (SYN flood)

 Long, low-throughput flows (beaconing)

Output

 Anomaly score

 Reason/trigger (ML or rule)

 Confidence

[   ] 5. Web Dashboard (Flask + Plotly)

 Real-time dashboard (auto-refresh)

 Display:

 Top talkers

 Top ports

 Bytes/sec time series

 Packets/sec time series

 Active flows

 Anomaly table with scores

 Drill-Down Flow View

 Show all features for a selected flow

 Show anomaly reason

 PCAP snippet (first N packets)

[   ] 6. Export / Storage

 CSV export of flow feature vectors

 Parquet export (for ML pipelines)

 JSON export of alerts

 Rolling logs by date

 Optional: SQLite or PostgreSQL storage backend
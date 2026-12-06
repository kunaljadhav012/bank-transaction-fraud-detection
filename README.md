# bank-transaction-fraud-detection
End-to-end banking fraud detection and transaction monitoring project built with MySQL and Power BI. Uses CTEs and window functions to flag brute-force logins, balance drains, impossible travel, spending spikes, and shared device/IP rings across 2,512 transactions, paired with an interactive DAX-driven risk surveillance dashboard.
# Bank Transaction Fraud Detection

A banking data analysis project built using MySQL and Power BI to detect suspicious transactions and monitor fraud risk across 2,512 transactions ($747.56K total volume).

## Tools Used

- MySQL (CTEs, Window Functions, Aggregations)
- Power BI (Power Query, DAX Measures & Calculated Columns)

## What This Project Does

SQL Fraud Checks (`transaction fraud detection_2.sql`)
- High Login Attempts: Flags accounts with more than 3 login attempts.
- Channel Comparison: Compares transactions and failed logins across ATM, Branch, and Online.
- Occupation Spending: Checks average online spend by customer occupation.
- Balance Drain: Flags debit transactions larger than the account balance.
- Shared Devices & IPs: Finds devices used by more than 5 accounts and IPs shared by 3 or more accounts with high login attempts.
- Impossible Travel: Uses `LAG()` to catch accounts transacting in two cities within 24 hours.
- Spending Spikes: Flags transactions higher than 3x the account's average spend.

Power BI Dashboard (`bank transaction dashboard.pbix`)
- KPI Cards: Shows Total Transactions (2,512), High Risk Logins (64), and High Risk Transactions (89).
- Interactive Slicers: Filters data by Year, Balance Drain Risk, and Login Attempt Risk.
- Visual Breakdowns: Charts transaction volume by Age Group, Month, Occupation, and Channel.

## Key Findings

- 64 transactions had high-risk login attempts (>3) and 89 triggered high-risk flags.
- Transaction volume is almost equal across ATM ($256K), Branch ($250K), and Online ($241K).
- Students had the highest transaction volume ($205.79K), followed by Engineers ($184.69K), Doctors ($180.65K), and Retired customers ($176.43K).
- Monthly volume dropped in April ($41.0K) and peaked in September ($72.8K).

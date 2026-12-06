create database bank;
use bank;

select * from transactions;

# 1 Brute-Force Detection
select * from transactions
where LoginAttempts > 3
order by TransactionAmount desc; 
#-- login attempt more than 3 can possibly mean someone trying to break into the account 


# 2 Channel Risk Breakdown
select Channel, count(*) as total_transactions, sum(TransactionAmount) as total_amount,
avg(LoginAttempts) as attempts
from transactions 
group by Channel;
#--Compares transaction volume, total spend, and average failed login attempts across channels (Online, ATM, Branch) to identify 
#which channel faces the highest credential-stuffing or brute-force attack exposure.


# 3 High-Value Occupation Analysis
select avg(TransactionAmount) as avg_transactions, CustomerOccupation, Channel
from transactions 
where Channel = 'Online'
group by  CustomerOccupation, Channel
order by avg_transactions desc;
#-- students are more likely to be in danger since they are the ones using online transactions the most where chances 
#of frauds are high


# 4 Account Balance Drain: List all
select * from transactions 
where TransactionType = 'Debit' and TransactionAmount > AccountBalance;
# ---Flags debit transactions where the spend exceeds the available account balance,
# signaling potential unauthorized account draining or overdraft exploitation.


# 5 Shared Device Ring
SELECT DeviceID, COUNT(DISTINCT AccountID) AS distinct_accounts, COUNT(*) AS total_transactions,
SUM(TransactionAmount) AS total_volume
FROM transactions
GROUP BY DeviceID
HAVING COUNT(DISTINCT AccountID) > 5
ORDER BY distinct_accounts DESC, total_volume DESC;
#-- Identifies devices linked to more than 5 distinct accounts, flagging potential device-sharing fraud rings or mule networks.


# 6 Shared IP Investigation
SELECT `IP Address`, COUNT(DISTINCT AccountID) AS distinct_accounts, COUNT(*) AS total_transactions,
MAX(LoginAttempts) AS max_login_attempts, SUM(TransactionAmount) AS total_volume
FROM transactions
GROUP BY `IP Address`
HAVING COUNT(DISTINCT AccountID) >= 3 AND MAX(LoginAttempts) >= 3
ORDER BY distinct_accounts DESC, max_login_attempts DESC, total_volume DESC;
#--- Identifies IP addresses shared across 3 or more distinct accounts that also experienced high login attempts (>= 3),
# flagging potential credential stuffing, botnet attacks, or coordinated mule network activity.


# 7 Multi-City Accounts
select AccountID, count(distinct Location) as locations, max(LoginAttempts) as max_attempts,
count(*) as transaction_count, sum(TransactionAmount) as total_amount 
from transactions
group by AccountID
order by locations desc, max_attempts desc, transaction_count desc, total_amount desc;
#--- Identifies accounts transacting across the highest number of distinct cities alongside high failed login attempts, 
#flagging potential account sharing, VPN/proxy masking, or compromised credentials.   


# 8 Impossible Travel
with transfer as (
select *, 
lag(Location) over (partition by AccountID order by TransactionDate) as prev_location,
lag(TransactionDate) over (partition by AccountID order by TransactionDate) as prev_date
from transactions
) 
select *,
 round(timestampdiff(minute, prev_date, TransactionDate) / 60, 2) as hours_diff
 from transfer
 where prev_location is not null and location <> prev_location
 and timestampdiff(hour, prev_date, TransactionDate) <= 24
 order by hours_diff asc;
 #--- # Detects "Impossible Travel" anomalies where an account transacts in two different cities within 24 hours,
 #signaling compromised credentials,cloned cards, or concurrent unauthorized access.


# 9 Spending Spike Anomaly
with spending as (
select *,
round(avg(TransactionAmount) over (partition by AccountID),2) as avg_spend 
from transactions
)
select TransactionID, AccountID, TransactionAmount, avg_spend,
round(TransactionAmount / avg_spend, 2)  as spike_in_spend
from spending 
where TransactionAmount > 3 * avg_spend
order by spike_in_spend desc, TransactionAmount desc;
#--- Flags transactions exceeding 3x the account's historical average spend, highlighting sudden high-value anomalies or
# potential unauthorized cash-outs.






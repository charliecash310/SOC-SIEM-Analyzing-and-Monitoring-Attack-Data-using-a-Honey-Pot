# SOC-SIEM-Analyzing-and-Monitoring-Attack-Data-using-a-Honey-Pot
This is a project from Josh Madakor that involves monitoring attack data from various RDP Brute Force Attempts.

# 🧠 Azure Honeypot & Sentinel Attack Map Lab

## Overview
This lab demonstrates how to create, monitor, and visualize security events from a **Windows 10 honeypot** hosted in **Microsoft Azure** using **Log Analytics**, **Sentinel**, and **Kusto Query Language (KQL)**.  

The goal is to simulate failed login attempts (Event ID 4625), forward logs to a central repository, enrich them with geolocation data, and visualize attacker sources on an interactive attack map.

> **Note:** I encountered some admin-level permission issues during setup but applied workarounds to complete the lab successfully. This report summarizes the full process and findings.

---

## 🧩 Part 1: Azure Subscription Setup

**Steps**
1. Create a free Azure account: [https://azure.microsoft.com/en-us/pricing/purchase-options/azure-account](https://azure.microsoft.com/en-us/pricing/purchase-options/azure-account)
2. If blocked from creating a free account:
   - Use a paid subscription and **shut down/delete resources** after completing the lab, **or**
   - Enroll in the [Cyber Range](https://skool.com/cyber-range) for flat-rate Azure access and additional learning resources.
3. Log into the Azure Portal: [https://portal.azure.com](https://portal.azure.com)

---

## 🧠 Part 2: Honeypot (Windows 11 VM)

**Goal:** Deploy a public-facing virtual machine to attract failed login attempts.

**Steps**
1. In the Azure portal, create a **Windows 10 VM**.
2. Choose an appropriate VM size (smaller = cheaper).
3. In the **Network Security Group (NSG)**:
   - Create an inbound rule that allows **all traffic**.
4. Inside the VM:
   - Disable Windows Firewall (`wf.msc` → Properties → Turn Off for all profiles).
5. Record your **VM public IP**, **username**, and **password**.

> ⚠️ *Note:* Leaving the VM exposed without a firewall is intentional for this honeypot scenario but should never be done in production.

---

## 🧩 Part 3: Generating & Observing Failed Logins

**Objective:** Simulate brute-force login attempts and verify logs.

**Steps**
1. Attempt to log in 3 times with an invalid username such as `employee`.
2. Successfully log in afterward.
3. Open **Event Viewer → Windows Logs → Security**.
4. Locate **Event ID 4625 – Failed Logon** entries.
5. Confirm that the failed attempts appear as expected.

> These logs will later be ingested by Log Analytics for centralized analysis.

---

## 🧠 Part 4: Log Forwarding & KQL Querying

**Steps**
1. Create a **Log Analytics Workspace (LAW)**.
2. Deploy **Microsoft Sentinel** and connect it to the LAW.
3. Configure the **Windows Security Events via AMA** connector.
4. Verify that the **Data Collection Rule (DCR)** and **Extension** were created.
5. Run sample KQL queries in Sentinel or Log Analytics:

```kql
SecurityEvent
| where EventID == 4625
| project TimeGenerated, AccountName, IpAddress, Computer
| order by TimeGenerated desc

# 🔐 Enterprise Access Control Analyzer

A comprehensive Python-based Streamlit application for analyzing enterprise user-access datasets, identifying privilege misuse, control gaps, and compliance risks.

## Features

### 📊 Dashboard

- Real-time monitoring of access control metrics
- Key performance indicators and risk indicators
- Visual analytics for access patterns

### 👥 User Analysis

- Comprehensive user access profiling
- Filter by department, role, and status
- Individual user risk assessment

### 🔑 Permission Audit

- Complete permission inventory
- Permission matrix visualization
- Unused access detection

### 📈 Risk Assessment

- **Rule-based risk logic** with configurable rules
- **Score-driven risk calculations** (0-100 scale)
- High-risk access pattern flagging
- Risk distribution analytics

### 📋 Audit Reports

- Audit-ready analytical reports
- Compliance checklist
- CSV export functionality
- Governance support

## Risk Rules Implemented

| Rule                   | Severity | Score |
| ---------------------- | -------- | ----- |
| Terminated User Access | Critical | 100   |
| Excessive Privileges   | High     | 85    |
| Privilege Escalation   | High     | 80    |
| SOD Violation          | High     | 75    |
| Contractor Overaccess  | Medium   | 65    |
| Dormant Account Access | Medium   | 60    |
| Unusual Access Pattern | Medium   | 55    |
| Orphan Account         | Low      | 30    |

## Installation

```bash
# Clone the repository
cd Enterprise-Access-Control-Analyzer

# Install dependencies
pip install -r requirements.txt

# Run the application
streamlit run app.py
```

## Technology Stack

- **Python** - Core programming language
- **Streamlit** - Web application framework
- **SQLite** - Local database storage
- **Pandas** - Data manipulation and analysis
- **Plotly** - Interactive visualizations

## Database Schema

### Users Table

- `user_id` - Unique identifier
- `name` - User name
- `department` - Department assignment
- `role` - User role
- `hire_date` - Employment start date
- `status` - Active/Inactive/Terminated
- `manager_id` - Reporting manager

### Access Permissions Table

- `permission_id` - Unique identifier
- `user_id` - Associated user
- `resource` - System/resource name
- `access_level` - Read/Write/Admin/Execute/Delete
- `granted_date` - Permission grant date
- `last_used` - Last access date
- `granted_by` - Approving authority

### Access Logs Table

- `log_id` - Unique identifier
- `user_id` - Associated user
- `resource` - Accessed resource
- `action` - Action performed
- `timestamp` - Event timestamp
- `ip_address` - Source IP
- `success` - Success/failure flag

## Usage

1. **Dashboard**: Start with the dashboard for an overview of your access control posture
2. **User Analysis**: Drill down into individual user access patterns
3. **Permission Audit**: Review and audit all permissions across resources
4. **Risk Assessment**: Identify and prioritize high-risk access patterns
5. **Audit Reports**: Generate compliance reports for governance reviews

## License

MIT License

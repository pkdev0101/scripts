#!/bin/bash

sed -i "/PASS_MAX_DAYS/d" /etc/login.defs
echo "PASS_MAX_DAYS 80" >> /etc/login.defs
sed -i "/PASS_MIN_DAYS/d" /etc/login.defs
echo "PASS_MIN_DAYS 10" >> /etc/login.defs
sed -i "/PASS_WARN_AGE/d" /etc/login.defs
echo "PASS_WARN_AGE 7" >> /etc/login.defs
sed -i "/PASS_MIN_LEN/d" /etc/login.defs
echo "PASS_MIN_LEN 10" >> /etc/login.defs
sed -i "/^FAILLOG_ENAB/d" /etc/login.defs
echo "FAILLOG_ENAB yes" >> /etc/login.defs
sed -i "/^LOG_UNKFAIL_ENAB/d" /etc/login.defs
echo "LOG_UNKFAIL_ENAB yes" >> /etc/login.defs

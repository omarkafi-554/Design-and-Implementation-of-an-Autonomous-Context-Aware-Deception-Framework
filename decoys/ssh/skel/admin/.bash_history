sudo systemctl status nginx
df -h
tail -n 50 /var/log/nginx/error.log
cd /srv/app && git pull
ls -la backups/
mysqldump -h db01.internal -u backup -p customers > backups/customers_$(date +%F).sql
gzip backups/customers_*.sql
crontab -l
vim notes/todo.txt
ssh deploy@app02.internal
exit

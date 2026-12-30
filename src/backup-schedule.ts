/** Keep the daily start time identical on both plans. Times are UTC. */
export const BACKUP_HOUR = 3
export const BACKUP_CRON = `17 ${BACKUP_HOUR} * * *`
export const HOURLY_CRON = '17 * * * *'
// Free uses the hourly slot for the export alone. Offset maintenance by half an hour
// so even an unusually busy purge cannot consume a pending backup's allowance.
export const FREE_MAINTENANCE_CRON = '47 * * * *'

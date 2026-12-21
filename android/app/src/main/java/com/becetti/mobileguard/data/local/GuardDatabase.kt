package com.becetti.mobileguard.data.local

import androidx.room.Dao
import androidx.room.Database
import androidx.room.Entity
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.PrimaryKey
import androidx.room.Query
import androidx.room.RoomDatabase
import androidx.room.Update
import com.becetti.mobileguard.core.model.IncidentStatus
import kotlinx.coroutines.flow.Flow

/**
 * Local-only persistence (Room/SQLite).
 *
 * Privacy contract: incidents store a short title + risk metadata, never
 * banking credentials, PINs, OTPs or full private messages. SMS incidents
 * keep only an 80-character truncated preview chosen by the repository.
 */
@Entity(tableName = "incidents")
data class IncidentEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val timestampMillis: Long,
    val category: String,
    val title: String,
    val detail: String,
    val score: Int,
    val level: String,
    val source: String,
    val packageName: String? = null,
    val status: String = IncidentStatus.DETECTED.name
)

@Entity(tableName = "threat_domains")
data class ThreatDomainEntity(
    @PrimaryKey val domain: String,
    val category: String,
    /** Only verified intelligence may influence scores / blocklists. */
    val verified: Boolean,
    val source: String,
    val updatedAtMillis: Long
)

@Entity(tableName = "threat_packages")
data class ThreatPackageEntity(
    @PrimaryKey val packageName: String,
    val verified: Boolean,
    val source: String,
    val updatedAtMillis: Long
)

@Dao
interface IncidentDao {
    @Query("SELECT * FROM incidents ORDER BY timestampMillis DESC")
    fun observeAll(): Flow<List<IncidentEntity>>

    @Query("SELECT * FROM incidents ORDER BY timestampMillis DESC LIMIT :limit")
    suspend fun recent(limit: Int): List<IncidentEntity>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insert(incident: IncidentEntity): Long

    @Update
    suspend fun update(incident: IncidentEntity)

    @Query("DELETE FROM incidents")
    suspend fun deleteAll()
}

@Dao
interface ThreatIntelDao {
    @Query("SELECT domain FROM threat_domains WHERE verified = 1")
    fun observeVerifiedDomains(): Flow<List<String>>

    @Query("SELECT packageName FROM threat_packages WHERE verified = 1")
    fun observeVerifiedPackages(): Flow<List<String>>

    @Query("SELECT * FROM threat_domains")
    suspend fun allDomains(): List<ThreatDomainEntity>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertDomains(domains: List<ThreatDomainEntity>)

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertPackages(packages: List<ThreatPackageEntity>)

    @Query("DELETE FROM threat_domains")
    suspend fun deleteAllDomains()

    @Query("DELETE FROM threat_packages")
    suspend fun deleteAllPackages()
}

@Database(
    entities = [IncidentEntity::class, ThreatDomainEntity::class, ThreatPackageEntity::class],
    version = 1,
    exportSchema = false
)
abstract class GuardDatabase : RoomDatabase() {
    abstract fun incidentDao(): IncidentDao
    abstract fun threatIntelDao(): ThreatIntelDao
}

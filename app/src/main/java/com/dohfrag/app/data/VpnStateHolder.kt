package com.dohfrag.app.data

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

enum class VpnStatus {
    DISCONNECTED,
    CONNECTING,
    CONNECTED,
    PAUSED_FOR_OTHER_VPN
}

data class LogEntry(
    val timestamp: String,
    val level: LogLevel,
    val message: String
)

enum class LogLevel {
    INFO,
    SUCCESS,
    WARN,
    ERROR
}

data class RuntimeStats(
    val dohQueries: Long = 0L,
    val fragmentedConnections: Long = 0L,
    val activeTcpSessions: Int = 0
)

object VpnStateHolder {
    private const val MAX_LOGS = 200

    private val _status = MutableStateFlow(VpnStatus.DISCONNECTED)
    val status: StateFlow<VpnStatus> = _status.asStateFlow()

    private val _stats = MutableStateFlow(RuntimeStats())
    val stats: StateFlow<RuntimeStats> = _stats.asStateFlow()

    private val _logs = MutableStateFlow<List<LogEntry>>(emptyList())
    val logs: StateFlow<List<LogEntry>> = _logs.asStateFlow()

    private val timeFormat = ThreadLocal.withInitial {
        SimpleDateFormat("HH:mm:ss", Locale.getDefault())
    }

    fun setStatus(newStatus: VpnStatus) {
        _status.value = newStatus
        if (newStatus == VpnStatus.DISCONNECTED || newStatus == VpnStatus.PAUSED_FOR_OTHER_VPN) {
            _stats.update { it.copy(activeTcpSessions = 0) }
        }
    }

    fun incrementDohQueries() {
        _stats.update { it.copy(dohQueries = it.dohQueries + 1) }
    }

    fun incrementFragmentedConnections() {
        _stats.update { it.copy(fragmentedConnections = it.fragmentedConnections + 1) }
    }

    fun setActiveTcpSessions(count: Int) {
        _stats.update { it.copy(activeTcpSessions = count) }
    }

    fun resetStats() {
        _stats.value = RuntimeStats()
    }

    fun log(message: String, level: LogLevel = LogLevel.INFO) {
        val ts = timeFormat.get()?.format(Date()) ?: "--:--:--"
        val entry = LogEntry(ts, level, message)
        _logs.update { current ->
            val next = current + entry
            if (next.size > MAX_LOGS) next.drop(next.size - MAX_LOGS) else next
        }
    }

    fun clearLogs() {
        _logs.value = emptyList()
    }
}

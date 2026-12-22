package com.nfc.inspector.ui

import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.AccountBalanceWallet
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.CreditCard
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.DeleteSweep
import androidx.compose.material.icons.filled.History
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Nfc
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Share
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Tab
import androidx.compose.material3.TabRow
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.scale
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.nfc.inspector.nfc.NfcScanResult

enum class NfcHardwareState {
    READY,
    DISABLED,
    UNAVAILABLE
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun NfcInspectorApp(
    nfcState: NfcHardwareState,
    isReading: Boolean,
    selectedScan: NfcScanResult?,
    history: List<NfcScanResult>,
    onSelectScan: (NfcScanResult?) -> Unit,
    onOpenNfcSettings: () -> Unit,
    onCopyReport: (NfcScanResult) -> Unit,
    onShareReport: (NfcScanResult) -> Unit,
    onDeleteScan: (String) -> Unit,
    onClearHistory: () -> Unit
) {
    var activeTab by remember { mutableIntStateOf(0) }

    Scaffold(
        topBar = {
            if (selectedScan != null) {
                TopAppBar(
                    title = {
                        Text(
                            selectedScan.title,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    },
                    navigationIcon = {
                        IconButton(onClick = { onSelectScan(null) }) {
                            Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back")
                        }
                    },
                    actions = {
                        IconButton(onClick = { onCopyReport(selectedScan) }) {
                            Icon(Icons.Default.ContentCopy, contentDescription = "Copy report")
                        }
                        IconButton(onClick = { onShareReport(selectedScan) }) {
                            Icon(Icons.Default.Share, contentDescription = "Share report")
                        }
                    },
                    colors = TopAppBarDefaults.topAppBarColors(
                        containerColor = MaterialTheme.colorScheme.surface
                    )
                )
            } else {
                TopAppBar(
                    title = {
                        Text(
                            if (activeTab == 0) "NFC Card Inspector" else "Scan History",
                            fontWeight = FontWeight.SemiBold
                        )
                    },
                    actions = {
                        if (activeTab == 1 && history.isNotEmpty()) {
                            IconButton(onClick = onClearHistory) {
                                Icon(Icons.Default.DeleteSweep, contentDescription = "Clear history")
                            }
                        }
                    },
                    colors = TopAppBarDefaults.topAppBarColors(
                        containerColor = MaterialTheme.colorScheme.surface
                    )
                )
            }
        },
        bottomBar = {
            if (selectedScan == null) {
                NavigationBar(containerColor = MaterialTheme.colorScheme.surface) {
                    NavigationBarItem(
                        selected = activeTab == 0,
                        onClick = { activeTab = 0 },
                        icon = { Icon(Icons.Default.Nfc, contentDescription = "Scan") },
                        label = { Text("Scan") }
                    )
                    NavigationBarItem(
                        selected = activeTab == 1,
                        onClick = { activeTab = 1 },
                        icon = { Icon(Icons.Default.History, contentDescription = "History") },
                        label = { Text("History (${history.size})") }
                    )
                }
            }
        }
    ) { padding ->
        Box(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .background(MaterialTheme.colorScheme.background)
        ) {
            when {
                selectedScan != null -> ScanDetailScreen(selectedScan)
                activeTab == 0 -> ScanReadyScreen(
                    nfcState = nfcState,
                    isReading = isReading,
                    lastScan = history.firstOrNull(),
                    onOpenNfcSettings = onOpenNfcSettings,
                    onOpenScan = { onSelectScan(it) }
                )
                else -> HistoryScreen(
                    history = history,
                    onOpenScan = { onSelectScan(it) },
                    onDeleteScan = onDeleteScan
                )
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun ScanReadyScreen(
    nfcState: NfcHardwareState,
    isReading: Boolean,
    lastScan: NfcScanResult?,
    onOpenNfcSettings: () -> Unit,
    onOpenScan: (NfcScanResult) -> Unit
) {
    val infiniteTransition = rememberInfiniteTransition(label = "pulse")
    val pulseScale by infiniteTransition.animateFloat(
        initialValue = 1f,
        targetValue = 1.18f,
        animationSpec = infiniteRepeatable(
            animation = tween(1400, easing = FastOutSlowInEasing),
            repeatMode = RepeatMode.Reverse
        ),
        label = "pulseScale"
    )

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 24.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.SpaceBetween
    ) {
        Spacer(modifier = Modifier.height(12.dp))

        // Status pill
        val (statusColor, statusText, statusIcon) = when (nfcState) {
            NfcHardwareState.READY -> Triple(Color(0xFF22C55E), "NFC Ready — Read-Only Mode", Icons.Default.CheckCircle)
            NfcHardwareState.DISABLED -> Triple(Color(0xFFF59E0B), "NFC is turned off", Icons.Default.Warning)
            NfcHardwareState.UNAVAILABLE -> Triple(Color(0xFFF87171), "No NFC hardware detected", Icons.Default.Warning)
        }
        Surface(
            color = statusColor.copy(alpha = 0.14f),
            shape = RoundedCornerShape(50)
        ) {
            Row(
                modifier = Modifier.padding(horizontal = 14.dp, vertical = 8.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Icon(statusIcon, contentDescription = null, tint = statusColor, modifier = Modifier.size(16.dp))
                Spacer(modifier = Modifier.width(6.dp))
                Text(statusText, color = statusColor, style = MaterialTheme.typography.labelMedium)
            }
        }

        // Central tap target
        Column(horizontalAlignment = Alignment.CenterHorizontally) {
            Box(contentAlignment = Alignment.Center) {
                Box(
                    modifier = Modifier
                        .size(180.dp)
                        .scale(if (nfcState == NfcHardwareState.READY) pulseScale else 1f)
                        .clip(CircleShape)
                        .background(
                            MaterialTheme.colorScheme.primary.copy(
                                alpha = if (nfcState == NfcHardwareState.READY) 0.12f else 0.05f
                            )
                        )
                )
                Box(
                    modifier = Modifier
                        .size(124.dp)
                        .clip(CircleShape)
                        .background(
                            Brush.linearGradient(
                                listOf(Color(0xFF0EA5E9), Color(0xFF6366F1))
                            )
                        ),
                    contentAlignment = Alignment.Center
                ) {
                    if (isReading) {
                        CircularProgressIndicator(
                            color = Color.White,
                            strokeWidth = 3.dp,
                            modifier = Modifier.size(44.dp)
                        )
                    } else {
                        Icon(
                            Icons.Default.Nfc,
                            contentDescription = "Tap NFC card",
                            tint = Color.White,
                            modifier = Modifier.size(56.dp)
                        )
                    }
                }
            }

            Spacer(modifier = Modifier.height(24.dp))

            Text(
                text = if (isReading) "Reading card..." else "Hold a card or tag near the back of your phone",
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.SemiBold,
                textAlign = TextAlign.Center
            )
            Spacer(modifier = Modifier.height(8.dp))
            Text(
                text = "Reads public metadata, NDEF records, EMV/NCMC offline balances & logs when exposed, and accessible memory blocks.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                textAlign = TextAlign.Center
            )

            if (nfcState == NfcHardwareState.DISABLED) {
                Spacer(modifier = Modifier.height(16.dp))
                Button(onClick = onOpenNfcSettings) {
                    Icon(Icons.Default.Settings, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(modifier = Modifier.width(8.dp))
                    Text("Open NFC Settings")
                }
            }
        }

        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(bottom = 16.dp),
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            if (lastScan != null) {
                Card(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable { onOpenScan(lastScan) },
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(14.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Icon(
                            Icons.Default.CreditCard,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.primary
                        )
                        Spacer(modifier = Modifier.width(12.dp))
                        Column(modifier = Modifier.weight(1f)) {
                            Text("Last scan: ${lastScan.title}", fontWeight = FontWeight.Medium, maxLines = 1, overflow = TextOverflow.Ellipsis)
                            Text(
                                lastScan.primaryHighlight ?: lastScan.uidHex,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                    }
                }
                Spacer(modifier = Modifier.height(12.dp))
            }

            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(6.dp, Alignment.CenterHorizontally),
                verticalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                listOf("EMV/NCMC", "DESFire", "NDEF", "MIFARE", "NTAG", "FeliCa", "NfcV", "NfcA/B").forEach { tech ->
                    Surface(
                        color = MaterialTheme.colorScheme.surfaceVariant,
                        shape = RoundedCornerShape(6.dp)
                    ) {
                        Text(
                            tech,
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp)
                        )
                    }
                }
            }
            Spacer(modifier = Modifier.height(6.dp))
            Text(
                "v1.2.0 · Strictly Read-Only",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.6f)
            )
        }
    }
}

@Composable
private fun HistoryScreen(
    history: List<NfcScanResult>,
    onOpenScan: (NfcScanResult) -> Unit,
    onDeleteScan: (String) -> Unit
) {
    if (history.isEmpty()) {
        Box(modifier = Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
            Column(horizontalAlignment = Alignment.CenterHorizontally, modifier = Modifier.padding(32.dp)) {
                Icon(
                    Icons.Default.History,
                    contentDescription = null,
                    modifier = Modifier.size(56.dp),
                    tint = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Spacer(modifier = Modifier.height(12.dp))
                Text("No scans yet", style = MaterialTheme.typography.titleMedium)
                Text(
                    "Tap any NFC card or tag on the Scan tab to inspect its contents.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    textAlign = TextAlign.Center
                )
            }
        }
        return
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        items(history, key = { it.id }) { item ->
            Card(
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable { onOpenScan(item) },
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(14.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Box(
                        modifier = Modifier
                            .size(42.dp)
                            .clip(RoundedCornerShape(10.dp))
                            .background(MaterialTheme.colorScheme.primary.copy(alpha = 0.16f)),
                        contentAlignment = Alignment.Center
                    ) {
                        Icon(
                            if (item.emvInfo != null) Icons.Default.CreditCard else Icons.Default.Nfc,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.primary
                        )
                    }
                    Spacer(modifier = Modifier.width(12.dp))
                    Column(modifier = Modifier.weight(1f)) {
                        Text(item.title, fontWeight = FontWeight.SemiBold, maxLines = 1, overflow = TextOverflow.Ellipsis)
                        Text(
                            item.primaryHighlight ?: item.category,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.primary,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                        Text(
                            "${item.uidHex}  •  ${item.formattedTimestamp()}",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                    IconButton(onClick = { onDeleteScan(item.id) }) {
                        Icon(
                            Icons.Default.Delete,
                            contentDescription = "Delete",
                            tint = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun ScanDetailScreen(scan: NfcScanResult) {
    var detailTab by remember(scan.id) { mutableIntStateOf(0) }
    val tabs = listOf("Overview", "Data / Logs", "Technical")

    Column(modifier = Modifier.fillMaxSize()) {
        TabRow(
            selectedTabIndex = detailTab,
            containerColor = MaterialTheme.colorScheme.surface
        ) {
            tabs.forEachIndexed { index, title ->
                Tab(
                    selected = detailTab == index,
                    onClick = { detailTab = index },
                    text = { Text(title, maxLines = 1) }
                )
            }
        }

        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            contentPadding = PaddingValues(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            when (detailTab) {
                0 -> {
                    // Hero summary card
                    item {
                        Card(
                            modifier = Modifier.fillMaxWidth(),
                            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.primaryContainer)
                        ) {
                            Column(modifier = Modifier.padding(16.dp)) {
                                Text(
                                    scan.category,
                                    style = MaterialTheme.typography.labelMedium,
                                    color = MaterialTheme.colorScheme.onPrimaryContainer.copy(alpha = 0.8f)
                                )
                                Spacer(modifier = Modifier.height(4.dp))
                                Text(
                                    scan.title,
                                    style = MaterialTheme.typography.headlineSmall,
                                    fontWeight = FontWeight.Bold,
                                    color = MaterialTheme.colorScheme.onPrimaryContainer
                                )
                                Spacer(modifier = Modifier.height(6.dp))
                                Text(
                                    "UID: ${scan.uidHex}",
                                    style = MaterialTheme.typography.bodySmall,
                                    fontFamily = FontFamily.Monospace,
                                    color = MaterialTheme.colorScheme.onPrimaryContainer.copy(alpha = 0.9f)
                                )
                                Text(
                                    scan.formattedTimestamp(),
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onPrimaryContainer.copy(alpha = 0.7f)
                                )
                                scan.emvInfo?.balances?.firstOrNull()?.let { primaryBal ->
                                    Spacer(modifier = Modifier.height(12.dp))
                                    HorizontalDivider(
                                        color = MaterialTheme.colorScheme.onPrimaryContainer.copy(alpha = 0.16f)
                                    )
                                    Spacer(modifier = Modifier.height(10.dp))
                                    Text(
                                        primaryBal.label,
                                        style = MaterialTheme.typography.labelSmall,
                                        color = MaterialTheme.colorScheme.onPrimaryContainer.copy(alpha = 0.78f)
                                    )
                                    Text(
                                        primaryBal.amount,
                                        style = MaterialTheme.typography.headlineMedium,
                                        fontWeight = FontWeight.Bold,
                                        color = Color(0xFF4ADE80)
                                    )
                                }
                            }
                        }
                    }

                    // EMV Balances & Card Info
                    scan.emvInfo?.let { emv ->
                        if (emv.balances.isNotEmpty()) {
                            item {
                                SectionCard(title = "Offline Balances", icon = Icons.Default.AccountBalanceWallet) {
                                    emv.balances.forEach { bal ->
                                        Row(
                                            modifier = Modifier
                                                .fillMaxWidth()
                                                .padding(vertical = 4.dp),
                                            horizontalArrangement = Arrangement.SpaceBetween
                                        ) {
                                            Column(modifier = Modifier.weight(1f)) {
                                                Text(bal.label, fontWeight = FontWeight.Medium)
                                                Text("Tag ${bal.tag}", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                                            }
                                            Text(
                                                bal.amount,
                                                style = MaterialTheme.typography.titleMedium,
                                                fontWeight = FontWeight.Bold,
                                                color = Color(0xFF4ADE80)
                                            )
                                        }
                                    }
                                }
                            }
                        }

                        item {
                            SectionCard(title = "EMV Card Details", icon = Icons.Default.CreditCard) {
                                KeyValueRow("Scheme", emv.detectedScheme)
                                if (emv.primaryLabel.isNotBlank()) KeyValueRow("Application Label", emv.primaryLabel)
                                emv.maskedPan?.let { KeyValueRow("Card Number (Masked)", it, monospace = true) }
                                emv.expiryDate?.let { KeyValueRow("Expiry", it) }
                                emv.effectiveDate?.let { KeyValueRow("Effective Date", it) }
                                emv.cardholderName?.let { KeyValueRow("Cardholder", it) }
                                emv.ncmcVersion?.let { KeyValueRow("NCMC Version", it) }
                                emv.cardLanguage?.let { KeyValueRow("Card Language", it) }
                                emv.atc?.let { KeyValueRow("App Txn Counter (ATC)", it) }
                                emv.pinTryCounter?.let { KeyValueRow("PIN Try Counter", it) }
                                emv.applications.forEach { app ->
                                    KeyValueRow("AID", app.aid, monospace = true)
                                }
                                emv.extraDetails.forEach { detail ->
                                    KeyValueRow(detail.key, detail.value)
                                }
                            }
                        }

                        if (emv.notes.isNotEmpty()) {
                            item {
                                InfoBanner(messages = emv.notes)
                            }
                        }
                    }

                    // Detected chip info, MIFARE value blocks, DESFire apps, FeliCa system, ISO 15693 memory
                    if (scan.detectedValues.isNotEmpty()) {
                        item {
                            SectionCard(title = "Card / Chip Highlights", icon = Icons.Default.Info) {
                                scan.detectedValues.forEach { item ->
                                    KeyValueRow(item.key, item.value, monospace = true)
                                }
                            }
                        }
                    }

                    // NDEF Preview
                    if (scan.ndefRecords.isNotEmpty()) {
                        item {
                            SectionCard(title = "NDEF Records (${scan.ndefRecords.size})", icon = Icons.Default.Nfc) {
                                scan.ndefRecords.forEachIndexed { idx, rec ->
                                    if (idx > 0) HorizontalDivider(modifier = Modifier.padding(vertical = 8.dp))
                                    Text("${rec.summary} (${rec.tnf})", fontWeight = FontWeight.Medium)
                                    if (rec.payloadText.isNotBlank()) {
                                        Spacer(modifier = Modifier.height(2.dp))
                                        Text(
                                            rec.payloadText,
                                            style = MaterialTheme.typography.bodyMedium,
                                            color = MaterialTheme.colorScheme.primary
                                        )
                                    }
                                }
                            }
                        }
                    }

                    // Technologies
                    item {
                        SectionCard(title = "Detected Technologies", icon = Icons.Default.Info) {
                            FlowRow(
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                                verticalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                scan.techList.forEach { tech ->
                                    AssistChip(onClick = {}, label = { Text(tech) })
                                }
                            }
                        }
                    }

                    if (scan.warnings.isNotEmpty()) {
                        item {
                            InfoBanner(messages = scan.warnings, isWarning = true)
                        }
                    }
                }

                1 -> {
                    // Transactions
                    val txns = scan.emvInfo?.transactions.orEmpty()
                    if (txns.isNotEmpty()) {
                        item {
                            Text("Offline Transaction Log (${txns.size})", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
                        }
                        items(txns) { tx ->
                            Card(
                                modifier = Modifier.fillMaxWidth(),
                                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)
                            ) {
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .padding(14.dp),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Column(modifier = Modifier.weight(1f)) {
                                        Text(tx.txnType, fontWeight = FontWeight.Medium)
                                        Text(
                                            "${tx.date} ${tx.time}".trim(),
                                            style = MaterialTheme.typography.bodySmall,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant
                                        )
                                        tx.details?.let { detail ->
                                            Text(
                                                detail,
                                                style = MaterialTheme.typography.labelSmall,
                                                fontFamily = FontFamily.Monospace,
                                                color = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.8f)
                                            )
                                        }
                                    }
                                    Column(horizontalAlignment = Alignment.End) {
                                        Text(tx.amount, fontWeight = FontWeight.Bold, color = MaterialTheme.colorScheme.primary)
                                        tx.balanceAfter?.let { bal ->
                                            Text(
                                                "Bal: $bal",
                                                style = MaterialTheme.typography.labelSmall,
                                                color = Color(0xFF4ADE80)
                                            )
                                        }
                                    }
                                }
                            }
                        }
                    }

                    // NDEF full records
                    if (scan.ndefRecords.isNotEmpty()) {
                        item {
                            Text("NDEF Raw Payloads", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
                        }
                        items(scan.ndefRecords) { rec ->
                            Card(
                                modifier = Modifier.fillMaxWidth(),
                                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)
                            ) {
                                Column(modifier = Modifier.padding(14.dp)) {
                                    Text("${rec.tnf} • Type: ${rec.type}", fontWeight = FontWeight.SemiBold)
                                    if (rec.payloadText.isNotBlank()) {
                                        Text(rec.payloadText, style = MaterialTheme.typography.bodyMedium, modifier = Modifier.padding(top = 4.dp))
                                    }
                                    if (rec.payloadHex.isNotBlank()) {
                                        Text(
                                            "HEX: ${rec.payloadHex}",
                                            style = MaterialTheme.typography.labelSmall,
                                            fontFamily = FontFamily.Monospace,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                                            modifier = Modifier.padding(top = 6.dp)
                                        )
                                    }
                                }
                            }
                        }
                    }

                    // Memory blocks (MIFARE / NfcV)
                    if (scan.memoryBlocks.isNotEmpty()) {
                        item {
                            Text("Memory Blocks (${scan.memoryBlocks.size})", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
                        }
                        items(scan.memoryBlocks) { block ->
                            Card(
                                modifier = Modifier.fillMaxWidth(),
                                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)
                            ) {
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .padding(horizontal = 12.dp, vertical = 10.dp),
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Text(
                                        block.label,
                                        style = MaterialTheme.typography.labelMedium,
                                        fontWeight = FontWeight.SemiBold,
                                        modifier = Modifier.width(84.dp)
                                    )
                                    if (block.isLocked) {
                                        Icon(
                                            Icons.Default.Lock,
                                            contentDescription = "Locked",
                                            tint = Color(0xFFF59E0B),
                                            modifier = Modifier.size(16.dp)
                                        )
                                        Spacer(modifier = Modifier.width(6.dp))
                                        Text(
                                            "Protected sector / key required",
                                            style = MaterialTheme.typography.bodySmall,
                                            color = Color(0xFFF59E0B)
                                        )
                                    } else {
                                        Column {
                                            Text(
                                                block.hex,
                                                style = MaterialTheme.typography.labelSmall,
                                                fontFamily = FontFamily.Monospace
                                            )
                                            Text(
                                                block.ascii,
                                                style = MaterialTheme.typography.labelSmall,
                                                fontFamily = FontFamily.Monospace,
                                                color = MaterialTheme.colorScheme.onSurfaceVariant
                                            )
                                        }
                                    }
                                }
                            }
                        }
                    }

                    if (txns.isEmpty() && scan.ndefRecords.isEmpty() && scan.memoryBlocks.isEmpty()) {
                        item {
                            EmptyTabPlaceholder("No NDEF records, offline logs, or readable memory blocks were exposed by this tag.")
                        }
                    }
                }

                2 -> {
                    // Tag properties
                    if (scan.properties.isNotEmpty()) {
                        item {
                            SectionCard(title = "Tag Properties", icon = Icons.Default.Info) {
                                scan.properties.forEach { prop ->
                                    KeyValueRow(prop.key, prop.value, monospace = true)
                                }
                            }
                        }
                    }

                    // APDU Trace
                    if (scan.apduLog.isNotEmpty()) {
                        item {
                            Text("APDU Exchange Log (${scan.apduLog.size})", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
                        }
                        items(scan.apduLog) { apdu ->
                            Card(
                                modifier = Modifier.fillMaxWidth(),
                                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)
                            ) {
                                Column(modifier = Modifier.padding(12.dp)) {
                                    Row(
                                        modifier = Modifier.fillMaxWidth(),
                                        horizontalArrangement = Arrangement.SpaceBetween
                                    ) {
                                        Text(
                                            apdu.description,
                                            style = MaterialTheme.typography.labelMedium,
                                            fontWeight = FontWeight.SemiBold,
                                            modifier = Modifier.weight(1f)
                                        )
                                        Text(
                                            apdu.statusWord,
                                            style = MaterialTheme.typography.labelMedium,
                                            fontFamily = FontFamily.Monospace,
                                            color = if (apdu.statusWord == "9000") Color(0xFF4ADE80) else Color(0xFFF59E0B)
                                        )
                                    }
                                    Text(
                                        apdu.statusMeaning,
                                        style = MaterialTheme.typography.labelSmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                    Spacer(modifier = Modifier.height(6.dp))
                                    Text(
                                        "TX: ${apdu.commandHex}",
                                        style = MaterialTheme.typography.labelSmall,
                                        fontFamily = FontFamily.Monospace
                                    )
                                    Text(
                                        "RX: ${apdu.responseHex}",
                                        style = MaterialTheme.typography.labelSmall,
                                        fontFamily = FontFamily.Monospace,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                }
                            }
                        }
                    }

                    if (scan.properties.isEmpty() && scan.apduLog.isEmpty()) {
                        item {
                            EmptyTabPlaceholder("No technical details recorded for this tag.")
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun SectionCard(
    title: String,
    icon: androidx.compose.ui.graphics.vector.ImageVector,
    content: @Composable () -> Unit
) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)
    ) {
        Column(modifier = Modifier.padding(16.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(icon, contentDescription = null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(18.dp))
                Spacer(modifier = Modifier.width(8.dp))
                Text(title, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
            }
            Spacer(modifier = Modifier.height(10.dp))
            content()
        }
    }
}

@Composable
private fun KeyValueRow(key: String, value: String, monospace: Boolean = false) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 3.dp),
        horizontalArrangement = Arrangement.SpaceBetween
    ) {
        Text(
            key,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.weight(0.45f)
        )
        Text(
            value,
            style = MaterialTheme.typography.bodySmall,
            fontFamily = if (monospace) FontFamily.Monospace else FontFamily.Default,
            textAlign = TextAlign.End,
            modifier = Modifier.weight(0.55f)
        )
    }
}

@Composable
private fun InfoBanner(messages: List<String>, isWarning: Boolean = false) {
    val accent = if (isWarning) Color(0xFFF59E0B) else MaterialTheme.colorScheme.primary
    Surface(
        color = accent.copy(alpha = 0.12f),
        shape = RoundedCornerShape(12.dp),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(modifier = Modifier.padding(14.dp)) {
            messages.forEach { msg ->
                Row(verticalAlignment = Alignment.Top, modifier = Modifier.padding(vertical = 2.dp)) {
                    Icon(
                        if (isWarning) Icons.Default.Warning else Icons.Default.Info,
                        contentDescription = null,
                        tint = accent,
                        modifier = Modifier
                            .padding(top = 2.dp)
                            .size(16.dp)
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    Text(msg, style = MaterialTheme.typography.bodySmall)
                }
            }
        }
    }
}

@Composable
private fun EmptyTabPlaceholder(text: String) {
    Box(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 48.dp, horizontal = 24.dp),
        contentAlignment = Alignment.Center
    ) {
        Text(
            text,
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            textAlign = TextAlign.Center
        )
    }
}

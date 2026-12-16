package com.example.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.AutoAwesome
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.EnhancedEncryption
import androidx.compose.material.icons.filled.Key
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.NoteAlt
import androidx.compose.material.icons.filled.PushPin
import androidx.compose.material.icons.filled.Visibility
import androidx.compose.material.icons.filled.VisibilityOff
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Slider
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.data.local.SecureNoteEntity
import com.example.data.local.VaultCredentialEntity
import com.example.data.model.FirewallPreferences
import com.example.ui.theme.LocalTacticalColors
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

private val PASSWORD_CATEGORIES = listOf("General", "Banking & UPI", "Email", "Dev / Cloud", "Social")
private val NOTE_CATEGORIES = listOf("Private", "Recovery Codes", "Finance", "Server / SSH", "IDs")

@Composable
fun VaultManagerSubScreen(
    prefs: FirewallPreferences,
    credentials: List<VaultCredentialEntity>,
    notes: List<SecureNoteEntity>,
    decryptText: (String) -> String,
    generateStrongPassword: (Int, Boolean) -> String,
    evaluateStrength: (String) -> Int,
    onSaveCredential: (Long, String, String, String, String, String, String, Boolean) -> Unit,
    onDeleteCredential: (Long) -> Unit,
    onTogglePinCredential: (VaultCredentialEntity) -> Unit,
    onSaveNote: (Long, String, String, String, Boolean) -> Unit,
    onDeleteNote: (Long) -> Unit,
    onTogglePinNote: (SecureNoteEntity) -> Unit,
    onCopySensitive: (String, String) -> Unit,
    onOpenSecuritySetup: () -> Unit
) {
    val tactical = LocalTacticalColors.current
    var activeSection by remember { mutableIntStateOf(0) } // 0 = Passwords, 1 = Secure Notes
    var searchQuery by remember { mutableStateOf("") }

    var showCredentialDialog by remember { mutableStateOf(false) }
    var editingCredential by remember { mutableStateOf<VaultCredentialEntity?>(null) }

    var showNoteDialog by remember { mutableStateOf(false) }
    var editingNote by remember { mutableStateOf<SecureNoteEntity?>(null) }

    val filteredCreds = remember(credentials, searchQuery) {
        val q = searchQuery.trim().lowercase()
        if (q.isBlank()) credentials
        else credentials.filter {
            it.serviceName.lowercase().contains(q) ||
                it.username.lowercase().contains(q) ||
                it.websiteOrApp.lowercase().contains(q) ||
                it.category.lowercase().contains(q)
        }
    }

    val filteredNotes = remember(notes, searchQuery) {
        val q = searchQuery.trim().lowercase()
        if (q.isBlank()) notes
        else notes.filter {
            it.title.lowercase().contains(q) || it.category.lowercase().contains(q)
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        // Header + AES-256-GCM status
        Card(
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
            border = BorderStroke(1.dp, tactical.cyanAccent.copy(alpha = 0.45f))
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(14.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Icon(
                    Icons.Filled.EnhancedEncryption,
                    contentDescription = "AES-256-GCM Vault",
                    tint = tactical.cyanAccent,
                    modifier = Modifier.size(26.dp)
                )
                Spacer(Modifier.width(10.dp))
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = "Password Manager & Secure Notepad",
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.Bold
                    )
                    Text(
                        text = "Hardware AndroidKeyStore AES-256-GCM encrypted offline vault",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
        }

        if (!prefs.hasVaultLockConfigured) {
            Surface(
                shape = RoundedCornerShape(12.dp),
                color = tactical.warning.copy(alpha = 0.14f),
                border = BorderStroke(1.dp, tactical.warning.copy(alpha = 0.5f)),
                modifier = Modifier.fillMaxWidth()
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Icon(Icons.Filled.Lock, contentDescription = null, tint = tactical.warning, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(8.dp))
                    Text(
                        text = "Set a PIN or Pattern in Settings to lock this Vault automatically.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurface,
                        modifier = Modifier.weight(1f)
                    )
                    TextButton(onClick = onOpenSecuritySetup) {
                        Text("Setup")
                    }
                }
            }
        }

        // Section switcher + Add CTA
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            FilterChip(
                selected = activeSection == 0,
                onClick = { activeSection = 0 },
                leadingIcon = { Icon(Icons.Filled.Key, contentDescription = null, modifier = Modifier.size(16.dp)) },
                label = { Text("Passwords (${credentials.size})") }
            )
            FilterChip(
                selected = activeSection == 1,
                onClick = { activeSection = 1 },
                leadingIcon = { Icon(Icons.Filled.NoteAlt, contentDescription = null, modifier = Modifier.size(16.dp)) },
                label = { Text("Notes (${notes.size})") }
            )
            Spacer(Modifier.weight(1f))
            Button(
                onClick = {
                    if (activeSection == 0) {
                        editingCredential = null
                        showCredentialDialog = true
                    } else {
                        editingNote = null
                        showNoteDialog = true
                    }
                },
                contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
                modifier = Modifier.testTag("vault_add_entry_button")
            ) {
                Icon(Icons.Filled.Add, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(4.dp))
                Text(if (activeSection == 0) "New Login" else "New Note")
            }
        }

        OutlinedTextField(
            value = searchQuery,
            onValueChange = { searchQuery = it },
            placeholder = {
                Text(if (activeSection == 0) "Search services, usernames, websites…" else "Search note titles or categories…")
            },
            singleLine = true,
            modifier = Modifier.fillMaxWidth()
        )

        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            contentPadding = PaddingValues(bottom = 24.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            if (activeSection == 0) {
                if (filteredCreds.isEmpty()) {
                    item {
                        EmptyVaultPlaceholder(
                            title = "No saved credentials yet",
                            subtitle = "Tap + New Login to store encrypted usernames, strong passwords, and recovery notes."
                        )
                    }
                } else {
                    items(filteredCreds, key = { it.id }) { entry ->
                        CredentialCard(
                            entry = entry,
                            decryptText = decryptText,
                            onCopyUser = { onCopySensitive("Username", entry.username) },
                            onCopyPassword = { onCopySensitive("Password", decryptText(entry.encryptedPassword)) },
                            onTogglePin = { onTogglePinCredential(entry) },
                            onEdit = {
                                editingCredential = entry
                                showCredentialDialog = true
                            },
                            onDelete = { onDeleteCredential(entry.id) }
                        )
                    }
                }
            } else {
                if (filteredNotes.isEmpty()) {
                    item {
                        EmptyVaultPlaceholder(
                            title = "No secure notes yet",
                            subtitle = "Tap + New Note to encrypt 2FA backup codes, recovery phrases, or private notes."
                        )
                    }
                } else {
                    items(filteredNotes, key = { it.id }) { note ->
                        SecureNoteCard(
                            note = note,
                            decryptText = decryptText,
                            onCopyBody = { onCopySensitive(note.title, decryptText(note.encryptedBody)) },
                            onTogglePin = { onTogglePinNote(note) },
                            onEdit = {
                                editingNote = note
                                showNoteDialog = true
                            },
                            onDelete = { onDeleteNote(note.id) }
                        )
                    }
                }
            }
        }
    }

    if (showCredentialDialog) {
        CredentialEditorDialog(
            initial = editingCredential,
            decryptText = decryptText,
            generateStrongPassword = generateStrongPassword,
            evaluateStrength = evaluateStrength,
            onDismiss = { showCredentialDialog = false },
            onSave = { service, user, pass, site, noteText, cat, pinned ->
                onSaveCredential(editingCredential?.id ?: 0L, service, user, pass, site, noteText, cat, pinned)
                showCredentialDialog = false
            }
        )
    }

    if (showNoteDialog) {
        SecureNoteEditorDialog(
            initial = editingNote,
            decryptText = decryptText,
            onDismiss = { showNoteDialog = false },
            onSave = { title, body, cat, pinned ->
                onSaveNote(editingNote?.id ?: 0L, title, body, cat, pinned)
                showNoteDialog = false
            }
        )
    }
}

@Composable
private fun EmptyVaultPlaceholder(title: String, subtitle: String) {
    Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.35f)),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(modifier = Modifier.padding(20.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text(text = title, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold)
            Text(text = subtitle, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}

@Composable
private fun CredentialCard(
    entry: VaultCredentialEntity,
    decryptText: (String) -> String,
    onCopyUser: () -> Unit,
    onCopyPassword: () -> Unit,
    onTogglePin: () -> Unit,
    onEdit: () -> Unit,
    onDelete: () -> Unit
) {
    val tactical = LocalTacticalColors.current
    var revealed by remember(entry.id) { mutableStateOf(false) }
    val plainPassword = remember(entry.encryptedPassword, revealed) {
        if (revealed) decryptText(entry.encryptedPassword) else "••••••••••••"
    }
    val plainNotes = remember(entry.encryptedNotes, revealed) {
        if (revealed && entry.encryptedNotes.isNotBlank()) decryptText(entry.encryptedNotes) else ""
    }
    val strengthColor = when {
        entry.strengthScore >= 75 -> tactical.safe
        entry.strengthScore >= 45 -> tactical.warning
        else -> tactical.threat
    }

    Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        border = BorderStroke(1.dp, if (entry.isPinned) tactical.cyanAccent.copy(alpha = 0.6f) else MaterialTheme.colorScheme.outline.copy(alpha = 0.25f))
    ) {
        Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(modifier = Modifier.weight(1f)) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text(
                            text = entry.serviceName,
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.Bold,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                        Surface(
                            shape = RoundedCornerShape(6.dp),
                            color = MaterialTheme.colorScheme.secondaryContainer
                        ) {
                            Text(
                                text = entry.category,
                                style = MaterialTheme.typography.labelSmall,
                                modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp)
                            )
                        }
                    }
                    if (entry.websiteOrApp.isNotBlank()) {
                        Text(
                            text = entry.websiteOrApp,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
                IconButton(onClick = onTogglePin) {
                    Icon(
                        Icons.Filled.PushPin,
                        contentDescription = if (entry.isPinned) "Unpin" else "Pin",
                        tint = if (entry.isPinned) tactical.cyanAccent else MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                IconButton(onClick = onEdit) {
                    Icon(Icons.Filled.Edit, contentDescription = "Edit credential")
                }
                IconButton(onClick = onDelete) {
                    Icon(Icons.Filled.Delete, contentDescription = "Delete credential", tint = tactical.threat)
                }
            }

            if (entry.username.isNotBlank()) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        text = "User: ${entry.username}",
                        style = MaterialTheme.typography.bodyMedium,
                        modifier = Modifier.weight(1f),
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                    OutlinedButton(
                        onClick = onCopyUser,
                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp)
                    ) {
                        Icon(Icons.Filled.ContentCopy, contentDescription = null, modifier = Modifier.size(14.dp))
                        Spacer(Modifier.width(4.dp))
                        Text("Copy User", style = MaterialTheme.typography.labelSmall)
                    }
                }
            }

            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    text = plainPassword,
                    fontFamily = FontFamily.Monospace,
                    style = MaterialTheme.typography.bodyMedium,
                    modifier = Modifier.weight(1f),
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                IconButton(onClick = { revealed = !revealed }) {
                    Icon(
                        imageVector = if (revealed) Icons.Filled.VisibilityOff else Icons.Filled.Visibility,
                        contentDescription = if (revealed) "Hide password" else "Reveal password"
                    )
                }
                OutlinedButton(
                    onClick = onCopyPassword,
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp)
                ) {
                    Icon(Icons.Filled.ContentCopy, contentDescription = null, modifier = Modifier.size(14.dp))
                    Spacer(Modifier.width(4.dp))
                    Text("Copy Pass", style = MaterialTheme.typography.labelSmall)
                }
            }

            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                LinearProgressIndicator(
                    progress = { (entry.strengthScore / 100f).coerceIn(0f, 1f) },
                    color = strengthColor,
                    modifier = Modifier.weight(1f)
                )
                Text(
                    text = "Strength ${entry.strengthScore}%",
                    style = MaterialTheme.typography.labelSmall,
                    color = strengthColor,
                    fontWeight = FontWeight.SemiBold
                )
            }

            if (plainNotes.isNotBlank()) {
                Text(
                    text = plainNotes,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }
    }
}

@Composable
private fun SecureNoteCard(
    note: SecureNoteEntity,
    decryptText: (String) -> String,
    onCopyBody: () -> Unit,
    onTogglePin: () -> Unit,
    onEdit: () -> Unit,
    onDelete: () -> Unit
) {
    val tactical = LocalTacticalColors.current
    var revealed by remember(note.id) { mutableStateOf(false) }
    val dateFmt = remember { SimpleDateFormat("MMM d, HH:mm", Locale.getDefault()) }
    val plainBody = remember(note.encryptedBody, revealed) {
        if (revealed) decryptText(note.encryptedBody) else ""
    }

    Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        border = BorderStroke(1.dp, if (note.isPinned) tactical.cyanAccent.copy(alpha = 0.6f) else MaterialTheme.colorScheme.outline.copy(alpha = 0.25f))
    ) {
        Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(modifier = Modifier.weight(1f)) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text(
                            text = note.title,
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.Bold
                        )
                        Surface(
                            shape = RoundedCornerShape(6.dp),
                            color = MaterialTheme.colorScheme.secondaryContainer
                        ) {
                            Text(
                                text = note.category,
                                style = MaterialTheme.typography.labelSmall,
                                modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp)
                            )
                        }
                    }
                    Text(
                        text = "Updated ${dateFmt.format(Date(note.updatedAtMs))}",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                IconButton(onClick = onTogglePin) {
                    Icon(
                        Icons.Filled.PushPin,
                        contentDescription = if (note.isPinned) "Unpin note" else "Pin note",
                        tint = if (note.isPinned) tactical.cyanAccent else MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                IconButton(onClick = onEdit) {
                    Icon(Icons.Filled.Edit, contentDescription = "Edit note")
                }
                IconButton(onClick = onDelete) {
                    Icon(Icons.Filled.Delete, contentDescription = "Delete note", tint = tactical.threat)
                }
            }

            if (revealed) {
                Surface(
                    shape = RoundedCornerShape(8.dp),
                    color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.45f),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(
                        text = plainBody.ifBlank { "(Empty note)" },
                        style = MaterialTheme.typography.bodyMedium,
                        modifier = Modifier.padding(10.dp)
                    )
                }
            } else {
                Text(
                    text = "Encrypted note — tap Reveal to decrypt in memory",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }

            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(onClick = { revealed = !revealed }) {
                    Icon(
                        if (revealed) Icons.Filled.VisibilityOff else Icons.Filled.Visibility,
                        contentDescription = null,
                        modifier = Modifier.size(16.dp)
                    )
                    Spacer(Modifier.width(6.dp))
                    Text(if (revealed) "Hide Note" else "Reveal")
                }
                OutlinedButton(onClick = onCopyBody) {
                    Icon(Icons.Filled.ContentCopy, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(6.dp))
                    Text("Copy")
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun CredentialEditorDialog(
    initial: VaultCredentialEntity?,
    decryptText: (String) -> String,
    generateStrongPassword: (Int, Boolean) -> String,
    evaluateStrength: (String) -> Int,
    onDismiss: () -> Unit,
    onSave: (String, String, String, String, String, String, Boolean) -> Unit
) {
    val tactical = LocalTacticalColors.current
    var serviceName by remember(initial) { mutableStateOf(initial?.serviceName.orEmpty()) }
    var username by remember(initial) { mutableStateOf(initial?.username.orEmpty()) }
    var rawPassword by remember(initial) {
        mutableStateOf(if (initial != null) decryptText(initial.encryptedPassword) else generateStrongPassword(18, true))
    }
    var websiteOrApp by remember(initial) { mutableStateOf(initial?.websiteOrApp.orEmpty()) }
    var rawNotes by remember(initial) {
        mutableStateOf(if (initial != null && initial.encryptedNotes.isNotBlank()) decryptText(initial.encryptedNotes) else "")
    }
    var category by remember(initial) { mutableStateOf(initial?.category ?: PASSWORD_CATEGORIES.first()) }
    var isPinned by remember(initial) { mutableStateOf(initial?.isPinned ?: false) }
    var genLength by remember { mutableIntStateOf(18) }
    var genSymbols by remember { mutableStateOf(true) }

    val strength = remember(rawPassword) { evaluateStrength(rawPassword) }
    val strengthColor = when {
        strength >= 75 -> tactical.safe
        strength >= 45 -> tactical.warning
        else -> tactical.threat
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(if (initial == null) "Save Encrypted Login" else "Edit Encrypted Login") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(
                    value = serviceName,
                    onValueChange = { serviceName = it },
                    label = { Text("Service / Bank / App *") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = username,
                    onValueChange = { username = it },
                    label = { Text("Username / Email / Phone") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = rawPassword,
                    onValueChange = { rawPassword = it },
                    label = { Text("Password *") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    LinearProgressIndicator(
                        progress = { (strength / 100f).coerceIn(0f, 1f) },
                        color = strengthColor,
                        modifier = Modifier.weight(1f)
                    )
                    Text("$strength%", style = MaterialTheme.typography.labelSmall, color = strengthColor)
                    OutlinedButton(
                        onClick = { rawPassword = generateStrongPassword(genLength, genSymbols) },
                        contentPadding = PaddingValues(horizontal = 8.dp, vertical = 4.dp)
                    ) {
                        Icon(Icons.Filled.AutoAwesome, contentDescription = null, modifier = Modifier.size(14.dp))
                        Spacer(Modifier.width(4.dp))
                        Text("Generate", style = MaterialTheme.typography.labelSmall)
                    }
                }
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text("Len $genLength", style = MaterialTheme.typography.labelSmall)
                    Slider(
                        value = genLength.toFloat(),
                        onValueChange = { genLength = it.toInt() },
                        valueRange = 12f..28f,
                        modifier = Modifier.weight(1f)
                    )
                    Checkbox(checked = genSymbols, onCheckedChange = { genSymbols = it })
                    Text("Sym", style = MaterialTheme.typography.labelSmall)
                }
                OutlinedTextField(
                    value = websiteOrApp,
                    onValueChange = { websiteOrApp = it },
                    label = { Text("Website URL / Package (Optional)") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = rawNotes,
                    onValueChange = { rawNotes = it },
                    label = { Text("Encrypted Notes (Optional)") },
                    maxLines = 2,
                    modifier = Modifier.fillMaxWidth()
                )
                FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    PASSWORD_CATEGORIES.forEach { cat ->
                        FilterChip(
                            selected = category == cat,
                            onClick = { category = cat },
                            label = { Text(cat, style = MaterialTheme.typography.labelSmall) }
                        )
                    }
                }
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Checkbox(checked = isPinned, onCheckedChange = { isPinned = it })
                    Text("Pin to top of Vault", style = MaterialTheme.typography.bodySmall)
                }
            }
        },
        confirmButton = {
            Button(
                onClick = { onSave(serviceName, username, rawPassword, websiteOrApp, rawNotes, category, isPinned) },
                enabled = serviceName.isNotBlank() && rawPassword.isNotBlank()
            ) {
                Text("Encrypt & Save")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("Cancel") }
        }
    )
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun SecureNoteEditorDialog(
    initial: SecureNoteEntity?,
    decryptText: (String) -> String,
    onDismiss: () -> Unit,
    onSave: (String, String, String, Boolean) -> Unit
) {
    var title by remember(initial) { mutableStateOf(initial?.title.orEmpty()) }
    var rawBody by remember(initial) {
        mutableStateOf(if (initial != null) decryptText(initial.encryptedBody) else "")
    }
    var category by remember(initial) { mutableStateOf(initial?.category ?: NOTE_CATEGORIES.first()) }
    var isPinned by remember(initial) { mutableStateOf(initial?.isPinned ?: false) }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(if (initial == null) "New Encrypted Note" else "Edit Encrypted Note") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(
                    value = title,
                    onValueChange = { title = it },
                    label = { Text("Note Title *") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = rawBody,
                    onValueChange = { rawBody = it },
                    label = { Text("Secret Content (AES-256-GCM Encrypted)") },
                    minLines = 4,
                    maxLines = 7,
                    modifier = Modifier.fillMaxWidth()
                )
                FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    NOTE_CATEGORIES.forEach { cat ->
                        FilterChip(
                            selected = category == cat,
                            onClick = { category = cat },
                            label = { Text(cat, style = MaterialTheme.typography.labelSmall) }
                        )
                    }
                }
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Checkbox(checked = isPinned, onCheckedChange = { isPinned = it })
                    Text("Pin to top of Vault", style = MaterialTheme.typography.bodySmall)
                }
            }
        },
        confirmButton = {
            Button(
                onClick = { onSave(title, rawBody, category, isPinned) },
                enabled = title.isNotBlank() || rawBody.isNotBlank()
            ) {
                Text("Encrypt Note")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("Cancel") }
        }
    )
}

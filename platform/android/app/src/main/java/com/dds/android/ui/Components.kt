package com.dds.android.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.autofill.ContentDataType
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDataType
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

val HeaderColor = Color(0xFF003366)
val HintColor = Color(0xFF555555)
private val BorderColor = Color(0xFFCCCCCC)

enum class Tone(val back: Color, val text: Color) {
    INFO(Color(0xFFE8F0FB), Color(0xFF0B3D75)),
    GOOD(Color(0xFFE6F4EA), Color(0xFF1E5E2E)),
    WARN(Color(0xFFFFF4E0), Color(0xFF8A5000)),
    BAD(Color(0xFFFDE8E8), Color(0xFF9B1C1C)),
}

@Composable
fun DdsTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = lightColorScheme(
            primary = HeaderColor,
            onPrimary = Color.White,
            secondaryContainer = Color(0xFFD6E3F5),
            background = Color(0xFFF7F8FA),
            surface = Color.White,
        ),
        content = content,
    )
}

@Composable
fun Heading(text: String, modifier: Modifier = Modifier) {
    Text(text, modifier, fontSize = 18.sp, fontWeight = FontWeight.SemiBold)
}

@Composable
fun Section(text: String, modifier: Modifier = Modifier) {
    Text(text, modifier.padding(top = 8.dp), fontSize = 16.sp, fontWeight = FontWeight.SemiBold)
}

@Composable
fun Body(text: String, modifier: Modifier = Modifier) {
    Text(text, modifier, style = MaterialTheme.typography.bodyMedium)
}

@Composable
fun Hint(text: String, modifier: Modifier = Modifier) {
    Text(text, modifier, color = HintColor, style = MaterialTheme.typography.bodyMedium)
}

/** Text that can be selected and copied: IDs, codes, commands. */
@Composable
fun Selectable(text: String, modifier: Modifier = Modifier, mono: Boolean = true) {
    SelectionContainer {
        Text(
            text,
            modifier,
            fontFamily = if (mono) FontFamily.Monospace else FontFamily.Default,
            fontSize = 13.sp,
        )
    }
}

/** A coloured box with a message; nothing when the message is empty. */
@Composable
fun Note(text: String, tone: Tone = Tone.INFO, tag: String = "") {
    if (text.isEmpty()) return
    SelectionContainer {
        Text(
            text,
            Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(6.dp))
                .background(tone.back)
                .padding(12.dp)
                .testTag(tag),
            color = tone.text,
            style = MaterialTheme.typography.bodyMedium,
        )
    }
}

/** One of the large cards of the start page. */
@Composable
fun Tile(title: String, text: String, tag: String, onClick: () -> Unit) {
    Surface(
        shape = RoundedCornerShape(6.dp),
        border = BorderStroke(1.dp, BorderColor),
        color = Color.White,
        modifier = Modifier.fillMaxWidth().testTag(tag),
        onClick = onClick,
    ) {
        Column(Modifier.padding(14.dp)) {
            Text(title, fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
            Text(text, Modifier.padding(top = 4.dp), color = HintColor, fontSize = 13.sp)
        }
    }
}

@Composable
fun Card(content: @Composable () -> Unit) {
    Column(
        Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(6.dp))
            .background(Color.White)
            .border(1.dp, BorderColor, RoundedCornerShape(6.dp))
            .padding(12.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        content()
    }
}

@Composable
fun Primary(text: String, tag: String, enabled: Boolean = true, onClick: () -> Unit) {
    Button(onClick, Modifier.fillMaxWidth().testTag(tag), enabled, shape = RoundedCornerShape(6.dp)) {
        Text(text)
    }
}

@Composable
fun Secondary(text: String, tag: String, enabled: Boolean = true, onClick: () -> Unit) {
    OutlinedButton(onClick, Modifier.fillMaxWidth().testTag(tag), enabled, shape = RoundedCornerShape(6.dp)) {
        Text(text)
    }
}

/**
 * Keeps a text field away from Android's autofill. Without this, Android offers
 * the phone's password manager what was typed, a security key's PIN included.
 */
fun Modifier.notForAutofill(): Modifier = semantics { contentDataType = ContentDataType.None }

@Composable
fun Field(
    value: String,
    label: String,
    tag: String,
    hint: String = "",
    singleLine: Boolean = true,
    onChange: (String) -> Unit,
) {
    OutlinedTextField(
        value = value,
        onValueChange = onChange,
        label = { Text(label) },
        supportingText = if (hint.isEmpty()) null else ({ Text(hint) }),
        singleLine = singleLine,
        keyboardOptions = KeyboardOptions(capitalization = KeyboardCapitalization.None, autoCorrectEnabled = false),
        modifier = Modifier.fillMaxWidth().testTag(tag).notForAutofill(),
    )
}

@Composable
fun CheckRow(text: String, checked: Boolean, tag: String, onChange: (Boolean) -> Unit) {
    Row(
        Modifier.fillMaxWidth().toggleable(checked, role = Role.Checkbox, onValueChange = onChange).testTag(tag),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Checkbox(checked, onCheckedChange = null, modifier = Modifier.padding(end = 8.dp, top = 8.dp, bottom = 8.dp))
        Body(text)
    }
}

@Composable
fun RadioRow(text: String, selected: Boolean, tag: String, onClick: () -> Unit) {
    Row(
        Modifier.fillMaxWidth().selectable(selected, role = Role.RadioButton, onClick = onClick).testTag(tag),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        RadioButton(selected, onClick = null, modifier = Modifier.padding(end = 8.dp, top = 10.dp, bottom = 10.dp))
        Body(text)
    }
}

/** A row of a list of people, which can be chosen. */
@Composable
fun PickRow(title: String, detail: String, selected: Boolean, tag: String, onClick: () -> Unit) {
    Column(
        Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(6.dp))
            .background(if (selected) Color(0xFFD6E3F5) else Color.White)
            .border(1.dp, if (selected) HeaderColor else BorderColor, RoundedCornerShape(6.dp))
            .clickable(onClick = onClick)
            .testTag(tag)
            .padding(10.dp),
    ) {
        Text(title, fontWeight = FontWeight.SemiBold, fontSize = 14.sp)
        Text(detail, color = HintColor, fontSize = 12.sp, fontFamily = FontFamily.Monospace)
    }
}

fun copyText(context: Context, label: String, text: String) {
    context.getSystemService(ClipboardManager::class.java)
        ?.setPrimaryClip(ClipData.newPlainText(label, text))
}

fun shareText(context: Context, title: String, text: String) {
    val send = Intent(Intent.ACTION_SEND).setType("text/plain").putExtra(Intent.EXTRA_TEXT, text)
    context.startActivity(Intent.createChooser(send, title))
}

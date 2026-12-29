/*
DS4Windows
Copyright (C) 2026 hbashton
SPDX-License-Identifier: GPL-3.0-or-later
*/

using System;
using System.IO;
using System.Xml;

namespace DS4Windows;

/// <summary>
/// Keeps settings introduced by newer builds when an older build rewrites
/// Profiles.xml and drops elements it does not know about.
/// </summary>
internal static class AppSettingsCompatibilityStore
{
    private static string GetPath(string profilePath) => profilePath + ".compat";

    public static bool? LoadSunshineControllerBridgeEnabled(string profilePath)
    {
        string path = GetPath(profilePath);
        if (!File.Exists(path)) return null;

        try
        {
            XmlDocument document = new();
            document.Load(path);
            string value = document.SelectSingleNode(
                "/AppSettingsCompatibility/SunshineControllerBridgeEnabled")
                ?.InnerText;
            return bool.TryParse(value, out bool enabled)
                ? enabled : null;
        }
        catch (Exception error)
        {
            AppLogger.LogToGui(
                $"Could not read DS4Windows compatibility settings: {error.Message}",
                false);
            return null;
        }
    }

    public static bool SaveSunshineControllerBridgeEnabled(string profilePath,
        bool enabled)
    {
        string path = GetPath(profilePath);
        string tempPath = path + ".tmp";

        try
        {
            XmlDocument document = new();
            document.AppendChild(document.CreateXmlDeclaration("1.0",
                "utf-8", null));
            XmlElement root = document.CreateElement(
                "AppSettingsCompatibility");
            document.AppendChild(root);
            XmlElement setting = document.CreateElement(
                "SunshineControllerBridgeEnabled");
            setting.InnerText = enabled.ToString();
            root.AppendChild(setting);

            using (FileStream stream = new FileStream(tempPath,
                FileMode.Create, FileAccess.Write, FileShare.None))
            {
                document.Save(stream);
            }

            File.Move(tempPath, path, overwrite: true);
            return true;
        }
        catch (Exception)
        {
            try { File.Delete(tempPath); }
            catch { }
            return false;
        }
    }
}

"""
=============================================================================
SIMPLE LAUNCHER - Easy way to run Email Forensics Analyzer
=============================================================================

Just run: python start.py

Then choose:
1 = GUI (buttons and windows - easiest!)
2 = CLI (text menu)
3 = Quick demo (automatic)

That's it! Super simple!
=============================================================================
"""

import os
import sys


def show_menu():
    """Show simple menu"""
    print("\n" + "="*60)
    print("  EMAIL FORENSICS ANALYZER - SIMPLE START")
    print("="*60 + "\n")
    print("Choose how to run:\n")
    print("  1️⃣  GUI - Graphical Interface (EASIEST!)")
    print("      👉 Buttons and windows")
    print("      👉 Best for beginners\n")
    print("  2️⃣  CLI - Command Line")
    print("      👉 Text menu")
    print("      👉 For advanced users\n")
    print("  3️⃣  Demo - Quick Test")
    print("      👉 Automatic analysis")
    print("      👉 Uses sample emails\n")
    print("  0️⃣  Exit\n")


def run_gui():
    """Run graphical interface"""
    print("\n🚀 Starting GUI...\n")
    os.system('python gui/forensic_analyzer_gui.py')


def run_cli():
    """Run command line interface"""
    print("\n🚀 Starting CLI...\n")
    os.system('python cli/forensic_analyzer.py')


def run_demo():
    """Run quick demo"""
    print("\n🚀 Running demo...\n")
    os.system('python cli/demo.py')


def main():
    """Main function"""
    while True:
        show_menu()
        
        choice = input("Your choice: ").strip()
        
        if choice == '1':
            run_gui()
        elif choice == '2':
            run_cli()
        elif choice == '3':
            run_demo()
        elif choice == '0':
            print("\n👋 Goodbye!\n")
            break
        else:
            print("\n❌ Invalid choice. Please enter 1, 2, 3, or 0\n")
            input("Press Enter to continue...")


if __name__ == "__main__":
    main()

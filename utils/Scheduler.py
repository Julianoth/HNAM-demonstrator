import os
import signal
import sched
import time
from multiprocessing import Process

scheduler = sched.scheduler(time.time, time.sleep)
processes = []


def new_repeating_event(delay: int, send_signal: signal.Signals, process_id: int):
    """
    Creates a new process with a timer that sends a signal to the passed process id.
    The created processes are stored in a list that has to be terminated at the end of the main program flow.
    Otherwise the program will run indefinitely as the event repeats itself.

    Parameters
    --------
    delay
        The delay between sent signals in seconds
    send_signal
        The signal that should be sent to the calling process
    process_id
        Process id to which the signal should be sent
    """
    p = Process(
        target=_create_repeating_event,
        kwargs={
            "delay": delay,
            "send_signal": send_signal,
            "process_id": process_id,
        },
    )
    processes.append(p)
    p.start()


def end_all_child_processes():
    for p in processes:
        p.terminate()


def _create_repeating_event(delay: int, send_signal: signal.Signals, process_id: int):
    """
    Enters a new event into the scheduler instance and sends a signal to the specified process id when the timer has finished.
    This method calls itself to create a infinite loop of events.
    """

    def exec_function():
        # os.kill sends the given signal to process
        os.kill(process_id, send_signal)

    scheduler.enter(delay, 0, exec_function)
    scheduler.run()
    _create_repeating_event(delay, send_signal, process_id)